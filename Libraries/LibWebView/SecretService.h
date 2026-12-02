/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/ByteBuffer.h>
#include <AK/ByteString.h>
#include <AK/Error.h>
#include <AK/HashMap.h>
#include <AK/Optional.h>
#include <AK/Time.h>
#include <AK/Vector.h>

struct DBusConnection;

namespace WebView {

// A connection to the Secret Service, the keyring of the user, with a session of it, for the calls of one operation.
// The calls share one time limit, except where the operation waits for the user.
// https://specifications.freedesktop.org/secret-service-spec/latest/
// NB: A session dies with the daemon that opened it, so no operation trusts the session of an earlier one.
class SecretService {
    AK_MAKE_NONCOPYABLE(SecretService);
    AK_MAKE_NONMOVABLE(SecretService);

public:
    // The attribute that names the schema of an item.
    static constexpr auto schema_attribute = "xdg:schema"sv;

    // The log prefix names the feature that the calls are for.
    explicit SecretService(StringView log_prefix);
    ~SecretService();

    // Whether the service can ask the user for the password of a keyring that is locked, which holds the caller for as
    // long as the user takes.
    enum class MayAskUser : u8 {
        No,
        Yes,
    };

    // Opens the session and the default collection. A collection that is locked and that the service does not unlock
    // without the user is not open.
    bool open(MayAskUser = MayAskUser::No);

    // Finds the default collection, which can be locked. The service then tells which items the collection has, and
    // nothing of what is in them.
    bool find_collection();

    // Whether the service runs, or the session bus can start it, and it has a default collection.
    bool is_usable();

    struct Attribute {
        StringView name;
        StringView value;
    };

    // The items of the collection that have all of the attributes.
    // NB: libdbus ends the process over a string that is not UTF-8, so each attribute must be UTF-8.
    Optional<Vector<ByteString>> search_items(ReadonlySpan<Attribute>);

    // Makes an item with the attributes and the secret, in the place of the one that has the same attributes, if any.
    bool create_item(ReadonlySpan<Attribute>, ByteString const& label, ReadonlyBytes secret_value, char const* content_type);

    // What a write to an item came to.
    enum class ItemWrite : u8 {
        Written,
        // The keyring has no such item, such as one that the user removed there.
        Gone,
        Failed,
    };

    // Gives the item that the keyring has the secret, and makes no item.
    ItemWrite write_item(ByteString const& item, ReadonlyBytes secret_value, char const* content_type);

    // The secrets of the items, with the item of each.
    struct ItemSecret {
        ByteString item;
        ByteBuffer value;
    };
    Optional<Vector<ItemSecret>> secrets_of(Vector<ByteString> const& items);

    // The attributes of the item, or nothing when the keyring gave them in a form that the browser cannot read. It is
    // an error when the keyring did not give them, which says nothing about the item.
    ErrorOr<Optional<HashMap<ByteString, ByteString>>> attributes_of(ByteString const& item);

    // Removes the item. An item that is already gone is removed.
    bool delete_item(ByteString const& item);

private:
    class Message;

    char const* session() const { return m_session.characters(); }
    char const* collection() const { return m_collection.characters(); }

    Message call(Message const&, Optional<ByteString&> error_name = {});
    bool complete_prompt(StringView prompt);
    bool connect();
    bool is_running_or_starts();
    bool open_session();
    bool find_default_collection();
    bool unlock_collection(MayAskUser);

    StringView m_log_prefix;
    DBusConnection* m_connection { nullptr };
    Optional<MonotonicTime> m_deadline;
    ByteString m_session;
    ByteString m_collection;
};

}
