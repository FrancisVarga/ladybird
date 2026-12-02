/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/String.h>
#include <LibWebView/SecretService.h>

#include <dbus/dbus.h>

namespace WebView {

// https://specifications.freedesktop.org/secret-service-spec/latest/
static constexpr auto secrets_bus_name = "org.freedesktop.secrets";
static constexpr auto secrets_path = "/org/freedesktop/secrets";
static constexpr auto secrets_service_interface = "org.freedesktop.Secret.Service";
static constexpr auto secrets_collection_interface = "org.freedesktop.Secret.Collection";
static constexpr auto secrets_item_interface = "org.freedesktop.Secret.Item";
static constexpr auto secrets_prompt_interface = "org.freedesktop.Secret.Prompt";

// NB: These calls can block the event loop, so a service that does not answer must not hold it for long. A caller
//     that waits for the user to unlock the keyring does so on a thread of its own.
static constexpr auto blocking_call_timeout = AK::Duration::from_seconds(5);
static constexpr auto keyring_prompt_timeout = AK::Duration::from_seconds(120);

class SecretService::Message {
    AK_MAKE_NONCOPYABLE(Message);

public:
    Message() = default;
    explicit Message(DBusMessage* message)
        : m_message(message)
    {
    }
    Message(Message&& other)
        : m_message(exchange(other.m_message, nullptr))
    {
    }
    Message& operator=(Message&& other)
    {
        if (this != &other) {
            if (m_message)
                dbus_message_unref(m_message);
            m_message = exchange(other.m_message, nullptr);
        }
        return *this;
    }
    ~Message()
    {
        if (m_message)
            dbus_message_unref(m_message);
    }

    static Message method_call(char const* bus_name, char const* path, char const* interface, char const* method)
    {
        auto* message = dbus_message_new_method_call(bus_name, path, interface, method);
        VERIFY(message);
        return Message { message };
    }

    explicit operator bool() const { return m_message; }
    DBusMessage* ptr() const { return m_message; }

private:
    DBusMessage* m_message { nullptr };
};

namespace {

void append_string(DBusMessageIter& iterator, char const* string)
{
    VERIFY(dbus_message_iter_append_basic(&iterator, DBUS_TYPE_STRING, &string));
}

void append_object_path(DBusMessageIter& iterator, char const* path)
{
    VERIFY(dbus_message_iter_append_basic(&iterator, DBUS_TYPE_OBJECT_PATH, &path));
}

void append_bytes(DBusMessageIter& iterator, ReadonlyBytes bytes)
{
    DBusMessageIter array;
    VERIFY(dbus_message_iter_open_container(&iterator, DBUS_TYPE_ARRAY, DBUS_TYPE_BYTE_AS_STRING, &array));
    auto const* data = bytes.data();
    VERIFY(dbus_message_iter_append_fixed_array(&array, DBUS_TYPE_BYTE, &data, static_cast<int>(bytes.size())));
    VERIFY(dbus_message_iter_close_container(&iterator, &array));
}

// Appends a secret, which is its session, the parameters of its encoding, its value and its content type.
void append_secret(DBusMessageIter& iterator, char const* session, ReadonlyBytes value, char const* content_type)
{
    DBusMessageIter secret;
    VERIFY(dbus_message_iter_open_container(&iterator, DBUS_TYPE_STRUCT, nullptr, &secret));
    append_object_path(secret, session);
    append_bytes(secret, {});
    append_bytes(secret, value);
    append_string(secret, content_type);
    VERIFY(dbus_message_iter_close_container(&iterator, &secret));
}

// Appends one entry of a dictionary of strings.
void append_string_entry(DBusMessageIter& dictionary, char const* key, char const* value)
{
    DBusMessageIter entry;
    VERIFY(dbus_message_iter_open_container(&dictionary, DBUS_TYPE_DICT_ENTRY, nullptr, &entry));
    append_string(entry, key);
    append_string(entry, value);
    VERIFY(dbus_message_iter_close_container(&dictionary, &entry));
}

// Appends a dictionary of the attributes of an item.
void append_attributes(DBusMessageIter& iterator, ReadonlySpan<SecretService::Attribute> attributes)
{
    DBusMessageIter dictionary;
    VERIFY(dbus_message_iter_open_container(&iterator, DBUS_TYPE_ARRAY, "{ss}", &dictionary));
    for (auto const& attribute : attributes)
        append_string_entry(dictionary, ByteString { attribute.name }.characters(), ByteString { attribute.value }.characters());
    VERIFY(dbus_message_iter_close_container(&iterator, &dictionary));
}

// The object path that the iterator is at, when it is at one.
Optional<ByteString> object_path_at(DBusMessageIter& iterator)
{
    if (dbus_message_iter_get_arg_type(&iterator) != DBUS_TYPE_OBJECT_PATH)
        return {};
    char const* path = nullptr;
    dbus_message_iter_get_basic(&iterator, &path);
    return ByteString { path };
}

// The object paths of the array that the iterator is at.
Optional<Vector<ByteString>> object_paths_at(DBusMessageIter& iterator)
{
    if (dbus_message_iter_get_arg_type(&iterator) != DBUS_TYPE_ARRAY || dbus_message_iter_get_element_type(&iterator) != DBUS_TYPE_OBJECT_PATH)
        return {};
    Vector<ByteString> paths;
    DBusMessageIter array;
    dbus_message_iter_recurse(&iterator, &array);
    for (auto path = object_path_at(array); path.has_value(); path = object_path_at(array)) {
        paths.append(path.release_value());
        dbus_message_iter_next(&array);
    }
    return paths;
}

// NB: The Secret Service says "/" where it has no object to name.
bool is_no_object(StringView path)
{
    return path == "/"sv;
}

// Whether the error of a call to an object says that the object is not there.
// NB: The specification names its own error for this. gnome-keyring-daemon answers a call to an item that is gone
//     as GDBus does, with an unknown method.
bool is_no_such_object_error(StringView error_name)
{
    return error_name.is_one_of("org.freedesktop.Secret.Error.NoSuchObject"sv, DBUS_ERROR_UNKNOWN_OBJECT ""sv, DBUS_ERROR_UNKNOWN_METHOD ""sv);
}

}

SecretService::SecretService(StringView log_prefix)
    : m_log_prefix(log_prefix)
{
}

SecretService::~SecretService()
{
    if (!m_connection)
        return;
    dbus_connection_close(m_connection);
    dbus_connection_unref(m_connection);
}

bool SecretService::open(MayAskUser may_ask_user)
{
    if (!find_collection())
        return false;
    // NB: The user answers in their own time, so each call then has its own time limit.
    if (may_ask_user == MayAskUser::Yes)
        m_deadline = {};
    return open_session() && unlock_collection(may_ask_user);
}

bool SecretService::find_collection()
{
    return connect() && find_default_collection();
}

bool SecretService::is_usable()
{
    return connect() && is_running_or_starts() && find_default_collection();
}

// Makes the call, and gives the name of the error to the caller that asks for it when the call fails.
SecretService::Message SecretService::call(Message const& message, Optional<ByteString&> error_name)
{
    auto timeout = blocking_call_timeout;
    if (m_deadline.has_value())
        timeout = max(*m_deadline - MonotonicTime::now(), AK::Duration::from_milliseconds(1));
    DBusError error;
    dbus_error_init(&error);
    auto* reply = dbus_connection_send_with_reply_and_block(m_connection, message.ptr(), static_cast<int>(timeout.to_milliseconds()), &error);
    if (!reply) {
        warnln("{}: The D-Bus call {} failed: {}", m_log_prefix, dbus_message_get_member(message.ptr()), error.message ? error.message : "unknown error");
        if (error_name.has_value())
            *error_name = error.name ? error.name : "";
        dbus_error_free(&error);
    }
    return Message { reply };
}

Optional<Vector<ByteString>> SecretService::search_items(ReadonlySpan<Attribute> attributes)
{
    auto message = Message::method_call(secrets_bus_name, collection(), secrets_collection_interface, "SearchItems");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(message.ptr(), &arguments);
    append_attributes(arguments, attributes);
    auto reply = call(message);
    DBusMessageIter results;
    if (!reply || !dbus_message_iter_init(reply.ptr(), &results))
        return {};
    return object_paths_at(results);
}

bool SecretService::create_item(ReadonlySpan<Attribute> attributes, ByteString const& label, ReadonlyBytes secret_value, char const* content_type)
{
    // NB: libdbus ends the process over a string that is not UTF-8. The label can have the name of a user in it,
    //     which comes from a page and can have a lone surrogate.
    auto valid_label = String::from_utf8_with_replacement_character(label.view(), String::WithBOMHandling::No).to_byte_string();

    auto message = Message::method_call(secrets_bus_name, collection(), secrets_collection_interface, "CreateItem");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(message.ptr(), &arguments);

    DBusMessageIter properties;
    VERIFY(dbus_message_iter_open_container(&arguments, DBUS_TYPE_ARRAY, "{sv}", &properties));
    {
        DBusMessageIter entry;
        DBusMessageIter variant;
        VERIFY(dbus_message_iter_open_container(&properties, DBUS_TYPE_DICT_ENTRY, nullptr, &entry));
        append_string(entry, "org.freedesktop.Secret.Item.Label");
        VERIFY(dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, DBUS_TYPE_STRING_AS_STRING, &variant));
        append_string(variant, valid_label.characters());
        VERIFY(dbus_message_iter_close_container(&entry, &variant));
        VERIFY(dbus_message_iter_close_container(&properties, &entry));

        VERIFY(dbus_message_iter_open_container(&properties, DBUS_TYPE_DICT_ENTRY, nullptr, &entry));
        append_string(entry, "org.freedesktop.Secret.Item.Attributes");
        VERIFY(dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "a{ss}", &variant));
        append_attributes(variant, attributes);
        VERIFY(dbus_message_iter_close_container(&entry, &variant));
        VERIFY(dbus_message_iter_close_container(&properties, &entry));
    }
    VERIFY(dbus_message_iter_close_container(&arguments, &properties));

    append_secret(arguments, session(), secret_value, content_type);

    dbus_bool_t replace = TRUE;
    VERIFY(dbus_message_iter_append_basic(&arguments, DBUS_TYPE_BOOLEAN, &replace));

    auto reply = call(message);
    DBusMessageIter results;
    if (!reply || !dbus_message_iter_init(reply.ptr(), &results))
        return false;
    // NB: The keyring is unlocked, so the service has no reason to make the item later, after a prompt.
    auto item = object_path_at(results);
    return item.has_value() && !is_no_object(*item);
}

// Gives the item that the keyring has the secret, and makes no item.
// NB: The call names no prompt. The service asks the user only to unlock a keyring, and this one is unlocked.
SecretService::ItemWrite SecretService::write_item(ByteString const& item, ReadonlyBytes secret_value, char const* content_type)
{
    ByteString error_name;
    auto set_secret = Message::method_call(secrets_bus_name, item.characters(), secrets_item_interface, "SetSecret");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(set_secret.ptr(), &arguments);
    append_secret(arguments, session(), secret_value, content_type);
    if (!call(set_secret, error_name))
        return is_no_such_object_error(error_name) ? ItemWrite::Gone : ItemWrite::Failed;

    // NB: An update changes the secret, and neither the attributes nor the label of the item.
    return ItemWrite::Written;
}

Optional<Vector<SecretService::ItemSecret>> SecretService::secrets_of(Vector<ByteString> const& items)
{
    Vector<ItemSecret> item_secrets;
    if (items.is_empty())
        return item_secrets;
    auto message = Message::method_call(secrets_bus_name, secrets_path, secrets_service_interface, "GetSecrets");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(message.ptr(), &arguments);
    DBusMessageIter item_paths;
    VERIFY(dbus_message_iter_open_container(&arguments, DBUS_TYPE_ARRAY, DBUS_TYPE_OBJECT_PATH_AS_STRING, &item_paths));
    for (auto const& item : items)
        append_object_path(item_paths, item.characters());
    VERIFY(dbus_message_iter_close_container(&arguments, &item_paths));
    append_object_path(arguments, session());

    auto reply = call(message);
    DBusMessageIter results;
    if (!reply || !dbus_message_iter_init(reply.ptr(), &results) || !dbus_message_has_signature(reply.ptr(), "a{o(oayays)}"))
        return {};
    DBusMessageIter secrets;
    dbus_message_iter_recurse(&results, &secrets);
    for (; dbus_message_iter_get_arg_type(&secrets) == DBUS_TYPE_DICT_ENTRY; dbus_message_iter_next(&secrets)) {
        DBusMessageIter entry;
        dbus_message_iter_recurse(&secrets, &entry);
        auto item = object_path_at(entry);
        dbus_message_iter_next(&entry);
        // NB: The value is the third part of a secret.
        DBusMessageIter secret;
        dbus_message_iter_recurse(&entry, &secret);
        dbus_message_iter_next(&secret);
        dbus_message_iter_next(&secret);
        DBusMessageIter value;
        dbus_message_iter_recurse(&secret, &value);
        u8 const* data = nullptr;
        int size = 0;
        dbus_message_iter_get_fixed_array(&value, &data, &size);
        item_secrets.append({ item.release_value(), MUST(ByteBuffer::copy(data, static_cast<size_t>(size))) });
    }
    return item_secrets;
}

// Shows the prompt that a call gave, and waits for the user to answer it. No prompt is an answer too.
// NB: The service is never told to take back a prompt that the user did not answer. gnome-keyring-daemon 50.0
//     ends with a failed assertion when it gets that call while the prompt of an unlock is with the user, also
//     when that is the prompt of another program. The service drops a prompt that nobody showed when the
//     connection goes away. A prompt that is with the user stays there until the user answers it.
bool SecretService::complete_prompt(StringView prompt)
{
    if (is_no_object(prompt))
        return true;
    ByteString prompt_path { prompt };
    auto match_rule = ByteString::formatted("type='signal',interface='{}',member='Completed',path='{}'", secrets_prompt_interface, prompt_path);
    dbus_bus_add_match(m_connection, match_rule.characters(), nullptr);

    auto message = Message::method_call(secrets_bus_name, prompt_path.characters(), secrets_prompt_interface, "Prompt");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(message.ptr(), &arguments);
    // NB: This is the ID of the window that the prompt belongs to. The backend knows no window.
    append_string(arguments, "");
    auto reply = call(message);
    if (!reply)
        return false;
    // NB: Every program on the bus can send a signal that names this prompt. The answer of the user is the signal
    //     of the service that took the call.
    auto const* sender = dbus_message_get_sender(reply.ptr());
    if (!sender)
        return false;
    ByteString service_name { sender };

    // NB: This holds the caller for as long as the user takes. The prompt is a window of the keyring, which does
    //     not need the event loop of the browser.
    auto deadline = MonotonicTime::now() + keyring_prompt_timeout;
    while (MonotonicTime::now() < deadline) {
        if (!dbus_connection_read_write(m_connection, 100))
            return false;
        while (auto signal = Message { dbus_connection_pop_message(m_connection) }) {
            if (!dbus_message_is_signal(signal.ptr(), secrets_prompt_interface, "Completed") || !dbus_message_has_path(signal.ptr(), prompt_path.characters()) || !dbus_message_has_sender(signal.ptr(), service_name.characters()))
                continue;
            DBusMessageIter results;
            dbus_bool_t was_dismissed = TRUE;
            if (dbus_message_iter_init(signal.ptr(), &results) && dbus_message_iter_get_arg_type(&results) == DBUS_TYPE_BOOLEAN)
                dbus_message_iter_get_basic(&results, &was_dismissed);
            return !was_dismissed;
        }
    }
    return false;
}

bool SecretService::connect()
{
    m_connection = dbus_bus_get_private(DBUS_BUS_SESSION, nullptr);
    if (!m_connection)
        return false;
    dbus_connection_set_exit_on_disconnect(m_connection, FALSE);
    m_deadline = MonotonicTime::now() + blocking_call_timeout;
    return true;
}

bool SecretService::is_running_or_starts()
{
    // NB: The bus starts only a service that it has a file for, and says of any other that it does not know it,
    //     also when that service runs. A service that the session started, such as a password manager, is one.
    //     dbus_bus_name_has_owner() and dbus_bus_start_service_by_name() take no time limit.
    auto name_has_owner = Message::method_call(DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS, "NameHasOwner");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(name_has_owner.ptr(), &arguments);
    append_string(arguments, secrets_bus_name);
    auto reply = call(name_has_owner);
    DBusMessageIter results;
    dbus_bool_t has_owner = FALSE;
    if (reply && dbus_message_iter_init(reply.ptr(), &results) && dbus_message_iter_get_arg_type(&results) == DBUS_TYPE_BOOLEAN)
        dbus_message_iter_get_basic(&results, &has_owner);
    if (has_owner)
        return true;

    auto start_service = Message::method_call(DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS, "StartServiceByName");
    dbus_message_iter_init_append(start_service.ptr(), &arguments);
    append_string(arguments, secrets_bus_name);
    dbus_uint32_t flags = 0;
    VERIFY(dbus_message_iter_append_basic(&arguments, DBUS_TYPE_UINT32, &flags));
    return static_cast<bool>(call(start_service));
}

bool SecretService::open_session()
{
    auto message = Message::method_call(secrets_bus_name, secrets_path, secrets_service_interface, "OpenSession");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(message.ptr(), &arguments);
    // NB: The secrets go over the session bus as they are. The bus is a socket of the user, and a program that
    //     can listen on it can ask the keyring for the secrets as well.
    append_string(arguments, "plain");
    DBusMessageIter variant;
    VERIFY(dbus_message_iter_open_container(&arguments, DBUS_TYPE_VARIANT, DBUS_TYPE_STRING_AS_STRING, &variant));
    append_string(variant, "");
    VERIFY(dbus_message_iter_close_container(&arguments, &variant));

    auto reply = call(message);
    DBusMessageIter results;
    if (!reply || !dbus_message_iter_init(reply.ptr(), &results) || !dbus_message_iter_next(&results))
        return false;
    auto session = object_path_at(results);
    if (!session.has_value())
        return false;
    m_session = session.release_value();
    return true;
}

bool SecretService::find_default_collection()
{
    auto message = Message::method_call(secrets_bus_name, secrets_path, secrets_service_interface, "ReadAlias");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(message.ptr(), &arguments);
    append_string(arguments, "default");
    auto reply = call(message);
    DBusMessageIter results;
    if (!reply || !dbus_message_iter_init(reply.ptr(), &results))
        return false;
    auto collection = object_path_at(results);
    if (!collection.has_value() || is_no_object(*collection)) {
        warnln("{}: The Secret Service has no default keyring", m_log_prefix);
        return false;
    }
    m_collection = collection.release_value();
    return true;
}

bool SecretService::unlock_collection(MayAskUser may_ask_user)
{
    auto message = Message::method_call(secrets_bus_name, secrets_path, secrets_service_interface, "Unlock");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(message.ptr(), &arguments);
    DBusMessageIter objects;
    VERIFY(dbus_message_iter_open_container(&arguments, DBUS_TYPE_ARRAY, DBUS_TYPE_OBJECT_PATH_AS_STRING, &objects));
    append_object_path(objects, collection());
    VERIFY(dbus_message_iter_close_container(&arguments, &objects));

    auto reply = call(message);
    DBusMessageIter results;
    if (!reply || !dbus_message_iter_init(reply.ptr(), &results))
        return false;
    auto unlocked = object_paths_at(results);
    if (!unlocked.has_value() || !dbus_message_iter_next(&results))
        return false;
    // NB: The service names a prompt when it has to ask for the password of a keyring that is locked.
    if (unlocked->contains_slow(m_collection))
        return true;
    auto prompt = object_path_at(results);
    if (!prompt.has_value() || is_no_object(*prompt))
        return false;
    return may_ask_user == MayAskUser::Yes && complete_prompt(*prompt);
}

ErrorOr<Optional<HashMap<ByteString, ByteString>>> SecretService::attributes_of(ByteString const& item)
{
    auto message = Message::method_call(secrets_bus_name, item.characters(), DBUS_INTERFACE_PROPERTIES, "Get");
    DBusMessageIter arguments;
    dbus_message_iter_init_append(message.ptr(), &arguments);
    append_string(arguments, secrets_item_interface);
    append_string(arguments, "Attributes");
    auto reply = call(message);
    if (!reply)
        return Error::from_string_literal("The keyring did not give the attributes of an item");
    if (!dbus_message_has_signature(reply.ptr(), "v"))
        return OptionalNone {};
    DBusMessageIter results;
    dbus_message_iter_init(reply.ptr(), &results);
    DBusMessageIter variant;
    dbus_message_iter_recurse(&results, &variant);
    if (dbus_message_iter_get_arg_type(&variant) != DBUS_TYPE_ARRAY || dbus_message_iter_get_element_type(&variant) != DBUS_TYPE_DICT_ENTRY)
        return OptionalNone {};
    HashMap<ByteString, ByteString> item_attributes;
    DBusMessageIter attributes;
    dbus_message_iter_recurse(&variant, &attributes);
    for (; dbus_message_iter_get_arg_type(&attributes) == DBUS_TYPE_DICT_ENTRY; dbus_message_iter_next(&attributes)) {
        DBusMessageIter entry;
        dbus_message_iter_recurse(&attributes, &entry);
        if (dbus_message_iter_get_arg_type(&entry) != DBUS_TYPE_STRING)
            return OptionalNone {};
        char const* key = nullptr;
        dbus_message_iter_get_basic(&entry, &key);
        if (!dbus_message_iter_next(&entry) || dbus_message_iter_get_arg_type(&entry) != DBUS_TYPE_STRING)
            return OptionalNone {};
        char const* value = nullptr;
        dbus_message_iter_get_basic(&entry, &value);
        item_attributes.set(ByteString { key }, ByteString { value });
    }
    return Optional<HashMap<ByteString, ByteString>> { move(item_attributes) };
}

bool SecretService::delete_item(ByteString const& item)
{
    ByteString error_name;
    auto reply = call(Message::method_call(secrets_bus_name, item.characters(), secrets_item_interface, "Delete"), error_name);
    // NB: An item that went away before the call is removed, as the caller wants it.
    if (!reply && is_no_such_object_error(error_name))
        return true;
    DBusMessageIter results;
    if (!reply || !dbus_message_iter_init(reply.ptr(), &results))
        return false;
    // NB: A keyring that asks the user about each item that it removes would hold the caller for as long as the user
    //     takes, so the item then stays.
    auto prompt = object_path_at(results);
    if (!prompt.has_value())
        return false;
    if (!is_no_object(*prompt)) {
        warnln("{}: The keyring asks the user before it removes an item, which the browser does not wait for", m_log_prefix);
        return false;
    }
    return true;
}

}
