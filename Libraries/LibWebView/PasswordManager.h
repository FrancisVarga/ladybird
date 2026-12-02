/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/Error.h>
#include <AK/Function.h>
#include <AK/String.h>
#include <AK/Vector.h>
#include <LibWebView/Export.h>

namespace WebView {

struct SavedLogin {
    String origin;
    String username;
    String password;
}; // origin = URL::Origin serialization, e.g. "https://example.com"

class WEBVIEW_API PasswordManager {
public:
    static PasswordManager& the();

    bool is_available() const;

    // Each callback runs later on the main event loop; never blocks the loop on a user prompt
    void logins_for_origin(String origin, Function<void(ErrorOr<Vector<SavedLogin>>)>);
    void all_logins(Function<void(ErrorOr<Vector<SavedLogin>>)>);
    void save_login(SavedLogin, Function<void(ErrorOr<void>)>); // replaces the item with same origin+username
    void remove_login(String origin, String username, Function<void(ErrorOr<void>)>);
    void is_never_saved(String origin, Function<void(bool)>);
    void set_never_save(String origin, Function<void(ErrorOr<void>)>);

private:
    PasswordManager() = default;
};

}
