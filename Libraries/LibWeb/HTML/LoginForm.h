/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/String.h>
#include <LibWeb/Forward.h>

namespace Web::HTML {

// NB: The password manager finds logins in forms with heuristics that no specification has. A form is a login form if
//     it has an enabled password field.

// Tells the page client about the login that form carries, if any, once its submission goes ahead.
void did_submit_form_for_login(HTMLFormElement&);

// Tells the page client that the user can fill a login into the form of input, if input is one of its login fields.
void login_field_did_receive_focus(HTMLInputElement&);

// Fills username and password into the form of input, as if the user typed them, if input is one of its login fields.
void fill_login_into_form_of(HTMLInputElement&, String const& username, String const& password);

}
