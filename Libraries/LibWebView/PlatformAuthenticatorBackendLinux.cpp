/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/AtomicRefCounted.h>
#include <AK/Base64.h>
#include <AK/ByteString.h>
#include <AK/HashMap.h>
#include <AK/Memory.h>
#include <AK/ScopeGuard.h>
#include <AK/Time.h>
#include <LibCore/EventLoop.h>
#include <LibThreading/Thread.h>
#include <LibUnicode/Normalize.h>
#include <LibWebView/PlatformAuthenticatorBackend.h>
#include <LibWebView/SecretService.h>
#include <RustFFI.h>

namespace WebView {

// The passkeys of the browser are items of the default collection of the Secret Service, which is the keyring of the
// user, https://specifications.freedesktop.org/secret-service-spec/latest/
// Each item has the schema below and the base64url encoding of the credential id as its attributes, and the rest of
// the credential as its secret.
//
// Linux has nothing that verifies the user of the device for a program without help from the administrator, so the
// user has a PIN for the passkeys of the browser. The private key of each passkey is encrypted with the key of a vault
// that only the PIN opens (Libraries/LibWebView/Rust/src/passkey_vault.rs), and the record of that vault is one more
// item of the keyring. A PIN that opens the vault is how the user is verified.
// FIXME: Keep each private key where the browser process cannot read its bytes, such as in the TPM of the machine.
static constexpr auto log_prefix = "Passkeys"sv;
static constexpr auto schema_name = "org.ladybird.Passkey"sv;
static constexpr auto credential_id_attribute = "credential-id"sv;
static constexpr auto pin_schema_name = "org.ladybird.PasskeyPin"sv;
static constexpr auto credential_content_type = "application/json";
static constexpr auto pin_record_content_type = "application/octet-stream";

// NB: The prompt of the browser takes a PIN that the vault takes, and no shorter one.
static_assert(shortest_browser_pin == FFI::SHORTEST_PIN);

// NB: The calls to the keyring block the event loop, for a short time at most. Only the wait for the user to unlock the
//     keyring is on a thread of its own, see open_storage().

// How long the keyring is not asked to unlock again after it stayed locked, so that a page that asks again and again
// does not put one prompt after the other in front of the user.
static constexpr auto locked_answer_lifetime = AK::Duration::from_seconds(10);
// How long the answer that the user cannot be verified holds, so that a page that asks often costs no calls.
static constexpr auto unavailable_answer_lifetime = AK::Duration::from_seconds(5);

// The attributes that tell the items of a schema of the browser from the other items of the keyring, and one passkey
// from the others when there is a credential id.
static Vector<SecretService::Attribute, 2> item_attributes(StringView schema, Optional<StringView> encoded_credential_id = {})
{
    Vector<SecretService::Attribute, 2> attributes { { SecretService::schema_attribute, schema } };
    if (encoded_credential_id.has_value())
        attributes.append({ credential_id_attribute, *encoded_credential_id });
    return attributes;
}

class PlatformAuthenticatorBackendLinux final : public PlatformAuthenticatorBackend {
public:
    AK_ALLOC_WITH_KMALLOC;

    virtual ~PlatformAuthenticatorBackendLinux() override
    {
        // NB: The thread that unlocks the keyring can still wait for the user, and then answers nobody.
        m_keyring_unlock->waiting.clear();
    }

    virtual bool can_verify_user() override
    {
        // NB: The user can always choose a PIN, so all that the backend needs is a keyring.
        if (m_has_keyring)
            return true;
        if (m_unavailable_until.has_value() && MonotonicTime::now() < *m_unavailable_until)
            return false;
        m_has_keyring = SecretService { log_prefix }.is_usable();
        // NB: The answer holds from when it came, because the question can take as long as the answer holds.
        if (!m_has_keyring)
            m_unavailable_until = MonotonicTime::now() + unavailable_answer_lifetime;
        return m_has_keyring;
    }

    virtual bool verifies_user_with_pin() const override { return true; }

    virtual bool can_keep_credentials() override { return can_verify_user(); }

    virtual bool can_have_credentials() override
    {
        // NB: A keyring that does not say which items it has can have passkeys.
        SecretService service { log_prefix };
        if (!service.find_collection())
            return true;
        auto items = service.search_items(item_attributes(schema_name));
        return !items.has_value() || !items->is_empty();
    }

    virtual u64 open_storage(StorageOpener opener, Function<void()> on_done) override
    {
        auto request_id = ++m_storage_request_id;
        // NB: A keyring that is open, as that of a session with a login is, needs no thread. The connection that asks
        //     is gone before the answer, because the caller goes on with its own calls to the keyring from there.
        bool is_open = false;
        {
            SecretService service { log_prefix };
            is_open = service.open();
        }
        if (is_open) {
            on_done();
            return request_id;
        }
        // NB: The user who asks gets the prompt of the keyring also right after one that they did not answer.
        if (opener == StorageOpener::Page && m_keyring_unlock->locked_until.has_value() && MonotonicTime::now() < *m_keyring_unlock->locked_until) {
            on_done();
            return request_id;
        }
        m_keyring_unlock->waiting.append({ request_id, move(on_done) });
        if (m_keyring_unlock->is_asking_user)
            return request_id;
        // NB: The user answers the prompt of the keyring in their own time, and the event loop does not wait for it.
        //     The thread has a connection of its own and gives its answer to the event loop that asked.
        m_keyring_unlock->is_asking_user = true;
        auto thread = Threading::Thread::construct("Keyring unlock"sv, [keyring_unlock = m_keyring_unlock, event_loop = Core::EventLoop::current_weak()] -> intptr_t {
            bool is_open = false;
            {
                SecretService service { log_prefix };
                is_open = service.open(SecretService::MayAskUser::Yes);
            }
            event_loop->deferred_invoke([keyring_unlock, is_open] {
                keyring_unlock->is_asking_user = false;
                if (!is_open)
                    keyring_unlock->locked_until = MonotonicTime::now() + locked_answer_lifetime;
                auto waiting = move(keyring_unlock->waiting);
                for (auto& request : waiting)
                    request.on_done();
            });
            return 0;
        });
        thread->start();
        thread->detach();
        return request_id;
    }

    virtual void cancel_open_storage(u64 request_id) override
    {
        auto& waiting = m_keyring_unlock->waiting;
        auto index = waiting.find_first_index_if([&](auto const& request) { return request.id == request_id; });
        if (!index.has_value())
            return;
        auto request = waiting.take(*index);
        // NB: The prompt of the keyring stays with the user, because the service cannot take it back, see
        //     SecretService::complete_prompt(). The thread goes on for it, so that the next request waits for
        //     that prompt, and a page that asks and takes back again and again gets no prompt for each time.
        Core::EventLoop::current().deferred_invoke([on_done = move(request.on_done)] mutable {
            on_done();
        });
    }

    virtual u64 verify_user(String const&, RequestPin request_pin, Function<void(bool)> on_complete) override
    {
        auto user_verification_id = ++m_user_verification_id;
        auto verification = make_ref_counted<UserVerification>();
        verification->id = user_verification_id;
        verification->request_pin = move(request_pin);
        verification->on_complete = move(on_complete);
        m_user_verifications.set(user_verification_id, verification);

        Optional<Vault> vault;
        SecretService service { log_prefix };
        if (verification->request_pin && service.open())
            vault = vault_of(service);
        if (!vault.has_value()) {
            Core::EventLoop::current().deferred_invoke([this, user_verification_id] {
                finish_user_verification(user_verification_id, {});
            });
            return user_verification_id;
        }
        verification->vault_record = move(vault->record);
        // NB: The answer comes later, also when the user interface answers the question at once.
        auto reason = verification->vault_record.has_value() ? PinPromptReason::BrowserPinRequired : PinPromptReason::NewBrowserPin;
        Core::EventLoop::current().deferred_invoke([this, verification, reason] {
            if (m_user_verifications.contains(verification->id))
                request_pin_for(verification, reason);
        });
        return user_verification_id;
    }

    virtual void cancel_user_verification(u64 user_verification_id) override
    {
        // NB: The user verification is over at once, so that a PIN that the user gives after this opens nothing.
        auto verification = m_user_verifications.take(user_verification_id);
        if (!verification.has_value())
            return;
        // NB: The answer comes later, as from a platform that takes its prompt away.
        Core::EventLoop::current().deferred_invoke([verification = verification.release_value()] {
            verification->on_complete(false);
        });
    }

    virtual Optional<Vector<PublicKeyCredentialSource>> load_credentials() override
    {
        SecretService service { log_prefix };
        if (!service.open())
            return {};
        auto items = service.search_items(item_attributes(schema_name));
        if (!items.has_value())
            return {};
        auto secrets = service.secrets_of(*items);
        // NB: The keyring leaves out the secret of an item that it does not give. A list without that passkey is not
        //     the list of the passkeys, so the read failed, and is done again the next time.
        if (!secrets.has_value() || secrets->size() != items->size())
            return {};
        Vector<PublicKeyCredentialSource> credentials;
        for (auto const& secret : *secrets) {
            auto credential_id = credential_id_of_item(service, secret.item);
            // NB: An item whose attributes the keyring did not give can be a passkey, so the read failed then too.
            if (credential_id.is_error())
                return {};
            if (!credential_id.value().has_value())
                continue;
            // NB: The private key of the credential stays as the keyring has it, which is encrypted.
            if (auto credential = deserialize_credential(credential_id.release_value().release_value(), secret.value); credential.has_value())
                credentials.append(credential.release_value());
        }
        return credentials;
    }

    virtual bool store_credential(PublicKeyCredentialSource const& credential) override
    {
        // NB: The keyring never gets a private key that is not encrypted.
        if (Authenticator::is_credential_private_key(credential.private_key))
            return false;
        auto encoded_credential_id = MUST(encode_base64url(credential.id, AK::OmitPadding::Yes));
        auto data = serialize_credential(credential);
        SecretService service { log_prefix };
        if (!service.open())
            return false;
        // NB: An item of the same attributes takes the place of the one that the keyring has.
        return service.create_item(item_attributes(schema_name, encoded_credential_id.bytes_as_string_view()), label_of(credential), data, credential_content_type);
    }

    virtual void update_credential(PublicKeyCredentialSource const& credential) override
    {
        if (!write_credential_again(credential))
            warnln("Passkeys: Could not update a passkey in the keyring");
    }

    virtual bool remove_credential(ReadonlyBytes credential_id) override
    {
        auto encoded_credential_id = MUST(encode_base64url(credential_id, AK::OmitPadding::Yes));
        SecretService service { log_prefix };
        if (!service.open())
            return false;
        auto items = service.search_items(item_attributes(schema_name, encoded_credential_id.bytes_as_string_view()));
        if (!items.has_value())
            return false;
        for (auto const& item : *items) {
            if (!service.delete_item(item))
                return false;
        }
        return true;
    }

    virtual Optional<bool> has_credential(ReadonlyBytes credential_id) override
    {
        // NB: A keyring that does not answer, or that is locked, can still have the passkey. Only a search that finds no
        //     item says it is gone.
        auto encoded_credential_id = MUST(encode_base64url(credential_id, AK::OmitPadding::Yes));
        SecretService service { log_prefix };
        if (!service.open())
            return {};
        auto items = service.search_items(item_attributes(schema_name, encoded_credential_id.bytes_as_string_view()));
        if (!items.has_value())
            return {};
        return !items->is_empty();
    }

    virtual bool unprotect_private_key(PublicKeyCredentialSource& credential) override
    {
        if (m_vault_key.is_empty())
            return false;
        ByteBuffer private_key;
        if (!FFI::webview_passkey_vault_unseal(ffi_bytes(m_vault_key), ffi_bytes(credential.id), ffi_bytes(credential.private_key), &private_key, take_bytes))
            return false;
        credential.private_key = move(private_key);
        return true;
    }

    virtual void protect_private_key(PublicKeyCredentialSource& credential) override
    {
        if (m_vault_key.is_empty() || !Authenticator::is_credential_private_key(credential.private_key))
            return;
        ByteBuffer sealed_private_key;
        if (!FFI::webview_passkey_vault_seal(ffi_bytes(m_vault_key), ffi_bytes(credential.id), ffi_bytes(credential.private_key), &sealed_private_key, take_bytes))
            return;
        secure_zero(credential.private_key.data(), credential.private_key.size());
        credential.private_key = move(sealed_private_key);
    }

private:
    // One user verification, from the question for the PIN to its answer.
    struct UserVerification : public RefCounted<UserVerification> {
        u64 id { 0 };
        RequestPin request_pin;
        Function<void(bool)> on_complete;
        // See Vault::record.
        Optional<ByteBuffer> vault_record;
    };

    static FFI::FfiBytes ffi_bytes(ReadonlyBytes bytes)
    {
        return { bytes.data(), bytes.size() };
    }

    // NB: The bytes can be the key of the vault. A ByteBuffer keeps a key of that size in itself, so a move of the
    //     buffer is a copy that leaves the key behind in the buffer that it came from. The bytes thus go to the
    //     buffer that keeps them, with no buffer in between.
    static void take_bytes(void* context, FFI::FfiBytes bytes)
    {
        auto& buffer = *static_cast<ByteBuffer*>(context);
        buffer.resize(bytes.length);
        ReadonlyBytes { bytes.data, bytes.length }.copy_to(buffer.bytes());
    }

    struct Vault {
        // The record of the vault that the PIN must open, or nothing when the user chooses a new PIN.
        Optional<ByteBuffer> record;
    };

    // The vault that the keyring has now, or nothing when the keyring does not say.
    static Optional<Vault> vault_of(SecretService& service)
    {
        auto passkeys = service.search_items(item_attributes(schema_name));
        auto pin_records = service.search_items(item_attributes(pin_schema_name));
        if (!passkeys.has_value() || !pin_records.has_value())
            return {};
        // NB: The PIN of a vault whose passkeys are all gone protects nothing, so the user chooses a new one then.
        //     That is also the way on for a user who forgot the PIN: they remove the passkeys that it kept.
        if (passkeys->is_empty())
            return Vault {};
        // NB: The passkeys of a vault whose record is gone cannot be opened again. A new vault beside them would make
        //     new passkeys that a later PIN opens while those do not, so the user removes them first.
        if (pin_records->is_empty()) {
            warnln("Passkeys: The keyring has passkeys but not the record of their PIN. Remove those passkeys in the settings to choose a new PIN.");
            return {};
        }
        // NB: A record that the keyring has but does not give is not a record that is gone. A new vault in its place
        //     would cost the user every passkey of the vault.
        auto secrets = service.secrets_of(*pin_records);
        if (!secrets.has_value() || secrets->is_empty())
            return {};
        return Vault { move(secrets->first().value) };
    }

    void request_pin_for(NonnullRefPtr<UserVerification> verification, PinPromptReason reason)
    {
        verification->request_pin(reason, [this, verification](Optional<String> pin) {
            // NB: The user verification can be over, such as when the page took its request back.
            if (!m_user_verifications.contains(verification->id))
                return;
            if (!pin.has_value()) {
                finish_user_verification(verification->id, {});
                return;
            }
            did_get_pin(verification, pin.release_value());
        });
    }

    void did_get_pin(NonnullRefPtr<UserVerification> verification, String const& given_pin)
    {
        // NB: The user answers in their own time, and the keyring can have another vault by then, such as one that
        //     the user chose a PIN for in another tab. The PIN was then for a vault that is gone: it must not open
        //     that vault, and it must not make a new vault in the place of the one that is there. The user is asked
        //     again, for the vault that the keyring has.
        SecretService service { log_prefix };
        auto vault = service.open() ? vault_of(service) : Optional<Vault> {};
        if (!vault.has_value()) {
            finish_user_verification(verification->id, {});
            return;
        }
        if (vault->record != verification->vault_record) {
            verification->vault_record = move(vault->record);
            request_pin_for(verification, verification->vault_record.has_value() ? PinPromptReason::BrowserPinRequired : PinPromptReason::NewBrowserPin);
            return;
        }

        // NB: One PIN can have more than one sequence of code points. The vault gets one of them.
        auto pin = Unicode::normalize(given_pin.bytes_as_string_view(), Unicode::NormalizationForm::NFC);

        // NB: The key is copied, not moved, for what take_bytes() says. This copy of it is cleared with the answer.
        ByteBuffer vault_key;
        ScopeGuard clear_vault_key = [&] { secure_zero(vault_key.data(), vault_key.size()); };
        if (verification->vault_record.has_value()) {
            switch (FFI::webview_passkey_vault_open(ffi_bytes(*verification->vault_record), ffi_bytes(pin.bytes()), &vault_key, take_bytes)) {
            case FFI::FfiVaultOpenResult::Opened:
                break;
            case FFI::FfiVaultOpenResult::WrongPin:
                request_pin_for(verification, PinPromptReason::BrowserPinWrong);
                return;
            case FFI::FfiVaultOpenResult::Malformed:
                warnln("Passkeys: The keyring has a record of the PIN that the browser cannot read");
                finish_user_verification(verification->id, {});
                return;
            }
        } else {
            // NB: The prompt takes no shorter PIN, so this is not what the user typed there.
            if (pin.code_points().length() < shortest_browser_pin) {
                request_pin_for(verification, PinPromptReason::NewBrowserPin);
                return;
            }
            struct NewVault {
                ByteBuffer record;
                ByteBuffer& key;
            } new_vault { {}, vault_key };
            bool did_create = FFI::webview_passkey_vault_create(
                ffi_bytes(pin.bytes()), &new_vault,
                [](void* context, FFI::FfiBytes record) { take_bytes(&static_cast<NewVault*>(context)->record, record); },
                [](void* context, FFI::FfiBytes key) { take_bytes(&static_cast<NewVault*>(context)->key, key); });
            if (!did_create || !service.create_item(item_attributes(pin_schema_name), "Ladybird passkey PIN"sv, new_vault.record, pin_record_content_type)) {
                finish_user_verification(verification->id, {});
                return;
            }
        }
        finish_user_verification(verification->id, vault_key);
    }

    // Ends the user verification. The user is verified when there is the key of the vault, and the private keys can
    // then be used until the caller has its answer. The key stays with the caller, who clears its own copy.
    void finish_user_verification(u64 user_verification_id, ReadonlyBytes vault_key)
    {
        auto verification = m_user_verifications.take(user_verification_id);
        if (!verification.has_value())
            return;
        bool is_verified = !vault_key.is_empty();
        m_vault_key.resize(vault_key.size());
        vault_key.copy_to(m_vault_key.bytes());
        (*verification)->on_complete(is_verified);
        secure_zero(m_vault_key.data(), m_vault_key.size());
        m_vault_key.clear();
    }

    static ByteString label_of(PublicKeyCredentialSource const& credential)
    {
        if (credential.user_name.has_value() && !credential.user_name->is_empty())
            return ByteString::formatted("Ladybird passkey for {} ({})", credential.rp_id, credential.user_name->to_utf8());
        return ByteString::formatted("Ladybird passkey for {}", credential.rp_id);
    }

    // Writes what changed in a passkey to the item that the keyring has of it.
    // NB: A passkey that is gone from the keyring, such as one that the user removed there, does not come back with what
    //     changed in it. The write goes to the item, not to a new one, so that also a passkey that goes away after the
    //     search stays away.
    bool write_credential_again(PublicKeyCredentialSource const& credential)
    {
        // NB: The keyring never gets a private key that is not encrypted.
        if (Authenticator::is_credential_private_key(credential.private_key))
            return false;
        auto encoded_credential_id = MUST(encode_base64url(credential.id, AK::OmitPadding::Yes));
        SecretService service { log_prefix };
        if (!service.open())
            return false;
        auto items = service.search_items(item_attributes(schema_name, encoded_credential_id.bytes_as_string_view()));
        if (!items.has_value())
            return false;
        auto data = serialize_credential(credential);
        for (auto const& item : *items) {
            if (service.write_item(item, data, credential_content_type) == SecretService::ItemWrite::Failed)
                return false;
        }
        return true;
    }

    // The credential id that the item has among its attributes, or nothing when it has none that the browser can
    // read. It is an error when the keyring did not give the attributes, which says nothing about the item.
    static ErrorOr<Optional<ByteBuffer>> credential_id_of_item(SecretService& service, ByteString const& item)
    {
        auto attributes = TRY(service.attributes_of(item));
        if (!attributes.has_value())
            return OptionalNone {};
        auto encoded_credential_id = attributes->get(credential_id_attribute);
        if (!encoded_credential_id.has_value())
            return OptionalNone {};
        auto credential_id = decode_base64url(*encoded_credential_id);
        if (credential_id.is_error())
            return OptionalNone {};
        return Optional<ByteBuffer> { credential_id.release_value() };
    }

    struct StorageRequest {
        u64 id { 0 };
        Function<void()> on_done;
    };
    // What the event loop knows of the thread that unlocks the keyring. The thread only keeps it alive, so that its
    // answer has a place to go when the backend is gone.
    struct KeyringUnlock : public AtomicRefCounted<KeyringUnlock> {
        Vector<StorageRequest> waiting;
        bool is_asking_user { false };
        Optional<MonotonicTime> locked_until;
    };
    u64 m_storage_request_id { 0 };
    NonnullRefPtr<KeyringUnlock> m_keyring_unlock { make_ref_counted<KeyringUnlock>() };

    // The user verifications that wait for the user.
    HashMap<u64, NonnullRefPtr<UserVerification>> m_user_verifications;
    u64 m_user_verification_id { 0 };
    // The key of the vault, for as long as the caller of a user verification takes its answer.
    ByteBuffer m_vault_key;

    bool m_has_keyring { false };
    Optional<MonotonicTime> m_unavailable_until;
};

OwnPtr<PlatformAuthenticatorBackend> PlatformAuthenticatorBackend::create()
{
    return make<PlatformAuthenticatorBackendLinux>();
}

}
