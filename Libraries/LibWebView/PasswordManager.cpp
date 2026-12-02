/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Platform.h>
#include <LibCore/EventLoop.h>
#include <LibWebView/PasswordManager.h>

#if defined(AK_OS_LINUX)
#    include <AK/Array.h>
#    include <AK/ByteBuffer.h>
#    include <AK/ByteString.h>
#    include <AK/Time.h>
#    include <LibThreading/Thread.h>
#    include <LibWebView/Application.h>
#    include <LibWebView/Profile.h>
#    include <LibWebView/SecretService.h>
#endif

namespace WebView {

PasswordManager& PasswordManager::the()
{
    static auto& manager = *new PasswordManager;
    return manager;
}

#if defined(AK_OS_LINUX)

// The logins that the browser saves are items of the default collection of the Secret Service, which is the keyring of
// the user, https://specifications.freedesktop.org/secret-service-spec/latest/
// Each login is an item of the schema below, with the profile, the origin and the username as its attributes, and the
// password in UTF-8 as its secret. An origin whose logins the user never wants to save is an item of the never-save
// schema, with the profile and the origin as its attributes, and no secret.
static constexpr auto log_prefix = "Passwords"sv;
static constexpr auto schema_name = "org.ladybird.Password"sv;
static constexpr auto never_save_schema_name = "org.ladybird.PasswordNeverSave"sv;
static constexpr auto profile_attribute = "profile"sv;
static constexpr auto origin_attribute = "origin"sv;
static constexpr auto username_attribute = "username"sv;
static constexpr auto secret_content_type = "text/plain";

// How long the keyring is not asked to unlock again after it stayed locked, so that a page that asks again and again
// does not put one prompt after the other in front of the user.
static constexpr auto locked_answer_lifetime = AK::Duration::from_seconds(10);
// How long the answer that there is no keyring holds, so that a page that asks often costs no calls.
static constexpr auto unavailable_answer_lifetime = AK::Duration::from_seconds(5);

namespace {

// A login as the keyring has it.
struct KeyringLogin {
    ByteString origin;
    ByteString username;
    ByteBuffer password;
};

// What an operation on the keyring found.
struct Outcome {
    Vector<KeyringLogin> logins;
    bool found { false };
};

// An operation on the keyring. Its work runs on a thread with a connection of its own, and the event loop gets what
// the work found. The work holds only copies that no other thread shares.
enum class NeedsUnlock : u8 {
    No,
    Yes,
};

struct Job {
    NeedsUnlock needs_unlock { NeedsUnlock::Yes };
    Function<ErrorOr<Outcome>(SecretService&)> work;
    Function<void(ErrorOr<Outcome>)> on_complete;
};

// NB: Only the event loop uses this.
struct State {
    // One job runs at a time, so that the user gets one prompt of the keyring at a time.
    Vector<Job> waiting;
    Function<void(ErrorOr<Outcome>)> on_complete_of_running_job;
    bool is_running { false };
    Optional<MonotonicTime> locked_until;

    bool has_keyring { false };
    Optional<MonotonicTime> unavailable_until;
};

State& keyring_state()
{
    static auto& state = *new State;
    return state;
}

// NB: This is the identity by which the browser tells its profiles apart, see Application::initialize(). The name
//     of a profile does not do that, since all profiles at a path of the user's choice have the same name.
ByteString profile_identity()
{
    return Profile::routing_identifier(Application::profile().paths().identity);
}

// What the label of an item names the site by.
StringView host_of(StringView origin)
{
    auto scheme_end = origin.find("://"sv);
    return scheme_end.has_value() ? origin.substring_view(*scheme_end + 3) : origin;
}

void run_next_job();

void finish_job(ErrorOr<Outcome> outcome)
{
    auto& state = keyring_state();
    auto on_complete = move(state.on_complete_of_running_job);
    state.is_running = false;
    on_complete(move(outcome));
    run_next_job();
}

void run_next_job()
{
    auto& state = keyring_state();
    if (state.is_running || state.waiting.is_empty())
        return;
    auto job = state.waiting.take_first();
    state.is_running = true;
    state.on_complete_of_running_job = move(job.on_complete);

    // NB: The user who asks gets the prompt of the keyring again only some time after one that they did not answer.
    auto may_ask_user = state.locked_until.has_value() && MonotonicTime::now() < *state.locked_until ? SecretService::MayAskUser::No : SecretService::MayAskUser::Yes;

    // NB: The user answers the prompt of the keyring in their own time, and the event loop does not wait for it.
    auto thread = Threading::Thread::construct("Password manager"sv, [work = move(job.work), needs_unlock = job.needs_unlock, may_ask_user, event_loop = Core::EventLoop::current_weak()]() mutable -> intptr_t {
        ErrorOr<Outcome> outcome = Error::from_string_literal("The keyring is not available or stayed locked");
        bool stayed_locked = false;
        {
            SecretService service { log_prefix };
            if (needs_unlock == NeedsUnlock::Yes ? service.open(may_ask_user) : service.find_collection())
                outcome = work(service);
            else
                stayed_locked = needs_unlock == NeedsUnlock::Yes;
        }
        event_loop->deferred_invoke([outcome = move(outcome), stayed_locked]() mutable {
            if (stayed_locked)
                keyring_state().locked_until = MonotonicTime::now() + locked_answer_lifetime;
            finish_job(move(outcome));
        });
        return 0;
    });
    thread->start();
    thread->detach();
}

void run(NeedsUnlock needs_unlock, Function<ErrorOr<Outcome>(SecretService&)> work, Function<void(ErrorOr<Outcome>)> on_complete)
{
    // NB: A temporary profile keeps nothing after it is gone, so the keyring of the user keeps nothing of it either.
    if (Application::profile().is_temporary()) {
        Core::deferred_invoke([on_complete = move(on_complete)] {
            on_complete(Error::from_string_literal("A temporary profile saves no passwords"));
        });
        return;
    }
    keyring_state().waiting.append({ needs_unlock, move(work), move(on_complete) });
    run_next_job();
}

ErrorOr<Outcome> read_logins(SecretService& service, ReadonlySpan<SecretService::Attribute> attributes)
{
    auto items = service.search_items(attributes);
    if (!items.has_value())
        return Error::from_string_literal("The keyring did not search its items");
    auto secrets = service.secrets_of(*items);
    // NB: The keyring leaves out the secret of an item that it does not give. A list without that login is not the
    //     list of the logins.
    if (!secrets.has_value() || secrets->size() != items->size())
        return Error::from_string_literal("The keyring did not give the passwords");
    Outcome outcome;
    for (auto& secret : *secrets) {
        auto item_attributes = TRY(service.attributes_of(secret.item));
        if (!item_attributes.has_value())
            continue;
        auto origin = item_attributes->get(origin_attribute);
        auto username = item_attributes->get(username_attribute);
        if (!origin.has_value() || !username.has_value())
            continue;
        outcome.logins.append({ origin.release_value(), username.release_value(), move(secret.value) });
    }
    return outcome;
}

ErrorOr<Vector<SavedLogin>> saved_logins_of(ErrorOr<Outcome> outcome)
{
    auto logins = TRY(move(outcome)).logins;
    Vector<SavedLogin> saved_logins;
    for (auto const& login : logins) {
        // NB: Another program can make an item of the schema whose parts are not UTF-8.
        auto origin = String::from_byte_string(login.origin);
        auto username = String::from_byte_string(login.username);
        auto password = String::from_utf8(StringView { login.password.bytes() });
        if (origin.is_error() || username.is_error() || password.is_error())
            continue;
        saved_logins.append({ origin.release_value(), username.release_value(), password.release_value() });
    }
    return saved_logins;
}

ErrorOr<void> void_of(ErrorOr<Outcome> outcome)
{
    TRY(move(outcome));
    return {};
}

}

bool PasswordManager::is_available() const
{
    if (Application::profile().is_temporary())
        return false;
    auto& state = keyring_state();
    if (state.has_keyring)
        return true;
    if (state.unavailable_until.has_value() && MonotonicTime::now() < *state.unavailable_until)
        return false;
    state.has_keyring = SecretService { log_prefix }.is_usable();
    if (!state.has_keyring)
        state.unavailable_until = MonotonicTime::now() + unavailable_answer_lifetime;
    return state.has_keyring;
}

void PasswordManager::logins_for_origin(String origin, Function<void(ErrorOr<Vector<SavedLogin>>)> on_complete)
{
    auto work = [profile = profile_identity(), origin = origin.to_byte_string()](SecretService& service) {
        Array<SecretService::Attribute, 3> attributes { { { SecretService::schema_attribute, schema_name }, { profile_attribute, profile }, { origin_attribute, origin } } };
        return read_logins(service, attributes);
    };
    run(NeedsUnlock::Yes, move(work), [on_complete = move(on_complete)](ErrorOr<Outcome> outcome) {
        on_complete(saved_logins_of(move(outcome)));
    });
}

void PasswordManager::all_logins(Function<void(ErrorOr<Vector<SavedLogin>>)> on_complete)
{
    auto work = [profile = profile_identity()](SecretService& service) {
        Array<SecretService::Attribute, 2> attributes { { { SecretService::schema_attribute, schema_name }, { profile_attribute, profile } } };
        return read_logins(service, attributes);
    };
    run(NeedsUnlock::Yes, move(work), [on_complete = move(on_complete)](ErrorOr<Outcome> outcome) {
        on_complete(saved_logins_of(move(outcome)));
    });
}

void PasswordManager::save_login(SavedLogin login, Function<void(ErrorOr<void>)> on_complete)
{
    auto host = host_of(login.origin);
    auto label = login.username.is_empty()
        ? ByteString::formatted("Ladybird password on {}", host)
        : ByteString::formatted("Ladybird password for {} on {}", login.username, host);
    auto work = [profile = profile_identity(), origin = login.origin.to_byte_string(), username = login.username.to_byte_string(), password = MUST(ByteBuffer::copy(login.password.bytes())), label = move(label)](SecretService& service) -> ErrorOr<Outcome> {
        Array<SecretService::Attribute, 4> attributes { { { SecretService::schema_attribute, schema_name }, { profile_attribute, profile }, { origin_attribute, origin }, { username_attribute, username } } };
        // NB: An item of the same attributes takes the place of the one that the keyring has.
        if (!service.create_item(attributes, label, password, secret_content_type))
            return Error::from_string_literal("The keyring did not save the password");
        return Outcome {};
    };
    run(NeedsUnlock::Yes, move(work), [on_complete = move(on_complete)](ErrorOr<Outcome> outcome) {
        on_complete(void_of(move(outcome)));
    });
}

void PasswordManager::remove_login(String origin, String username, Function<void(ErrorOr<void>)> on_complete)
{
    auto work = [profile = profile_identity(), origin = origin.to_byte_string(), username = username.to_byte_string()](SecretService& service) -> ErrorOr<Outcome> {
        Array<SecretService::Attribute, 4> attributes { { { SecretService::schema_attribute, schema_name }, { profile_attribute, profile }, { origin_attribute, origin }, { username_attribute, username } } };
        auto items = service.search_items(attributes);
        if (!items.has_value())
            return Error::from_string_literal("The keyring did not search its items");
        for (auto const& item : *items) {
            if (!service.delete_item(item))
                return Error::from_string_literal("The keyring did not remove the password");
        }
        return Outcome {};
    };
    run(NeedsUnlock::Yes, move(work), [on_complete = move(on_complete)](ErrorOr<Outcome> outcome) {
        on_complete(void_of(move(outcome)));
    });
}

void PasswordManager::is_never_saved(String origin, Function<void(bool)> on_complete)
{
    auto work = [profile = profile_identity(), origin = origin.to_byte_string()](SecretService& service) -> ErrorOr<Outcome> {
        Array<SecretService::Attribute, 3> attributes { { { SecretService::schema_attribute, never_save_schema_name }, { profile_attribute, profile }, { origin_attribute, origin } } };
        auto items = service.search_items(attributes);
        if (!items.has_value())
            return Error::from_string_literal("The keyring did not search its items");
        return Outcome { .logins = {}, .found = !items->is_empty() };
    };
    // NB: The keyring tells which items it has also while it is locked, so the question brings up no prompt.
    run(NeedsUnlock::No, move(work), [on_complete = move(on_complete)](ErrorOr<Outcome> outcome) {
        // NB: A keyring that does not answer says nothing against saving.
        on_complete(!outcome.is_error() && outcome.value().found);
    });
}

void PasswordManager::set_never_save(String origin, Function<void(ErrorOr<void>)> on_complete)
{
    auto label = ByteString::formatted("Ladybird never saves passwords on {}", host_of(origin));
    auto work = [profile = profile_identity(), origin = origin.to_byte_string(), label = move(label)](SecretService& service) -> ErrorOr<Outcome> {
        Array<SecretService::Attribute, 3> attributes { { { SecretService::schema_attribute, never_save_schema_name }, { profile_attribute, profile }, { origin_attribute, origin } } };
        if (!service.create_item(attributes, label, {}, secret_content_type))
            return Error::from_string_literal("The keyring did not save the choice to never save passwords");
        return Outcome {};
    };
    run(NeedsUnlock::Yes, move(work), [on_complete = move(on_complete)](ErrorOr<Outcome> outcome) {
        on_complete(void_of(move(outcome)));
    });
}

#else

static Error unavailable_error()
{
    return Error::from_string_literal("Saving passwords is not available on this platform");
}

bool PasswordManager::is_available() const
{
    return false;
}

void PasswordManager::logins_for_origin(String, Function<void(ErrorOr<Vector<SavedLogin>>)> on_complete)
{
    Core::deferred_invoke([on_complete = move(on_complete)] { on_complete(unavailable_error()); });
}

void PasswordManager::all_logins(Function<void(ErrorOr<Vector<SavedLogin>>)> on_complete)
{
    Core::deferred_invoke([on_complete = move(on_complete)] { on_complete(unavailable_error()); });
}

void PasswordManager::save_login(SavedLogin, Function<void(ErrorOr<void>)> on_complete)
{
    Core::deferred_invoke([on_complete = move(on_complete)] { on_complete(unavailable_error()); });
}

void PasswordManager::remove_login(String, String, Function<void(ErrorOr<void>)> on_complete)
{
    Core::deferred_invoke([on_complete = move(on_complete)] { on_complete(unavailable_error()); });
}

void PasswordManager::is_never_saved(String, Function<void(bool)> on_complete)
{
    Core::deferred_invoke([on_complete = move(on_complete)] { on_complete(false); });
}

void PasswordManager::set_never_save(String, Function<void(ErrorOr<void>)> on_complete)
{
    Core::deferred_invoke([on_complete = move(on_complete)] { on_complete(unavailable_error()); });
}

#endif

}
