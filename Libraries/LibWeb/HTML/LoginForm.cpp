/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibGC/RootVector.h>
#include <LibWeb/DOM/Document.h>
#include <LibWeb/DOM/Event.h>
#include <LibWeb/HTML/EventNames.h>
#include <LibWeb/HTML/HTMLFormElement.h>
#include <LibWeb/HTML/HTMLInputElement.h>
#include <LibWeb/HTML/LocalNavigable.h>
#include <LibWeb/HTML/LoginForm.h>
#include <LibWeb/HTML/Scripting/Environments.h>
#include <LibWeb/HighResolutionTime/TimeOrigin.h>
#include <LibWeb/Page/Page.h>
#include <LibWeb/UIEvents/InputEvent.h>
#include <LibWeb/UIEvents/InputTypes.h>

namespace Web::HTML {

using TypeAttributeState = HTMLInputElement::TypeAttributeState;

namespace {

struct LoginFields {
    GC::Ptr<HTMLInputElement> username;
    GC::RootVector<GC::Ref<HTMLInputElement>> passwords;
};

enum class UsernameNeedsValue : u8 {
    No,
    Yes,
};

}

static bool is_http_or_https(URL::URL const& url)
{
    return url.scheme().is_one_of("http"sv, "https"sv);
}

static bool could_be_username_field(HTMLInputElement const& input)
{
    return first_is_one_of(input.type_state(), TypeAttributeState::Text, TypeAttributeState::Email, TypeAttributeState::Telephone);
}

static bool has_autofill_field_name(HTMLInputElement const& input, Utf16View field_name)
{
    return input.parse_autocomplete_attribute().field_name == field_name;
}

// The login fields of form, or nothing if form has no enabled password field.
static Optional<LoginFields> login_fields_of(HTMLFormElement const& form, UsernameNeedsValue username_needs_value)
{
    GC::RootVector<GC::Ref<HTMLInputElement>> inputs;
    for (auto const& node : form_associated_elements_in_tree_order(form)) {
        if (auto* input = as_if<HTMLInputElement>(*node); input && input->enabled())
            inputs.append(*input);
    }

    LoginFields fields;
    for (auto input : inputs) {
        if (input->type_state() == TypeAttributeState::Password)
            fields.passwords.append(input);
    }
    if (fields.passwords.is_empty())
        return {};

    // The username field is the one that says so with autocomplete=username, or else autocomplete=email...
    for (auto field_name : { u"username"sv, u"email"sv }) {
        for (auto input : inputs) {
            if (could_be_username_field(input) && has_autofill_field_name(input, field_name)) {
                fields.username = input;
                return fields;
            }
        }
    }

    // ...or else the last text, email or tel field before the first password field. On submission, it must have a value.
    for (auto input : inputs) {
        if (input == fields.passwords.first())
            break;
        if (could_be_username_field(input) && (username_needs_value == UsernameNeedsValue::No || !input->value().is_empty()))
            fields.username = input;
    }
    return fields;
}

// The login fields of the form of input, if input is one of them.
static Optional<LoginFields> login_fields_containing(HTMLInputElement& input)
{
    if (input.type_state() != TypeAttributeState::Password && !could_be_username_field(input))
        return {};
    auto* form = input.form();
    if (!form)
        return {};
    auto fields = login_fields_of(*form, UsernameNeedsValue::No);
    if (!fields.has_value())
        return {};
    if (fields->username.ptr() != &input && !fields->passwords.contains_slow(GC::Ref { input }))
        return {};
    return fields;
}

// The password field that a submission carries the password of.
static GC::Ptr<HTMLInputElement> password_field_for_submission(ReadonlySpan<GC::Ref<HTMLInputElement>> passwords)
{
    // A new password, as on sign-up or password change pages, is the one to save.
    for (auto password : passwords) {
        if (has_autofill_field_name(password, u"new-password"sv) && !password->value().is_empty())
            return password;
    }
    if (passwords.size() == 1)
        return passwords.first();

    GC::RootVector<GC::Ref<HTMLInputElement>> non_empty;
    for (auto password : passwords) {
        if (!password->value().is_empty())
            non_empty.append(password);
    }
    if (non_empty.is_empty())
        return {};

    // A password and its confirmation are equal. Otherwise, the old password of a change comes before the new one.
    auto first_value = non_empty.first()->value();
    if (all_of(non_empty, [&](auto password) { return password->value() == first_value; }))
        return non_empty.first();
    return non_empty.last();
}

void did_submit_form_for_login(HTMLFormElement& form)
{
    auto& document = form.document();
    if (!is_http_or_https(document.url()))
        return;

    auto fields = login_fields_of(form, UsernameNeedsValue::Yes);
    if (!fields.has_value())
        return;
    auto password_field = password_field_for_submission(fields->passwords);
    if (!password_field)
        return;
    auto password = password_field->value();
    if (password.is_empty())
        return;
    auto username = fields->username ? fields->username->value() : Utf16String {};

    document.page().client().page_did_submit_login_form(document.url(), username.to_utf8(), password.to_utf8());
}

void login_field_did_receive_focus(HTMLInputElement& input)
{
    if (!is_http_or_https(input.document().url()) || !login_fields_containing(input).has_value())
        return;

    // NB: Focus can change in the middle of other steps, such as removing the focused element. The geometry waits for
    //     a task, where layout can run.
    input.queue_an_element_task(Task::Source::UserInteraction, GC::create_function(GC::Heap::the(), GC::captures(input), [](auto& input) {
        auto& document = input.document();
        if (document.focused_area().ptr() != &input)
            return;
        auto navigable = document.navigable();
        if (!navigable)
            return;

        // NB: Like the select dropdown, the dropdown goes under the field and is at least as wide.
        auto rect = input.get_bounding_client_rect();
        auto position = navigable->to_page_position(CSSPixelPoint { rect.x(), rect.bottom() });
        auto& page = document.page();
        auto minimum_width = static_cast<i32>(rect.width() * page.client().device_pixels_per_css_pixel());
        page.client().page_did_focus_login_field(document.url(), page.css_to_device_point(position).template to_type<int>(), minimum_width);
    }));
}

// Sets the value of field as the user would, with an input and a change event.
static void fill_field(HTMLInputElement& field, Utf16String const& value)
{
    if (!field.is_mutable() || field.value() == value)
        return;
    MUST(field.set_value(value));

    UIEvents::InputEventInit input_event_init;
    input_event_init.bubbles = true;
    input_event_init.composed = true;
    input_event_init.input_type = UIEvents::InputTypes::insertReplacementText;
    field.dispatch_event(UIEvents::InputEvent::create_from_platform_event(EventNames::input, input_event_init, {}, HighResolutionTime::current_high_resolution_time(relevant_global_object(field))));

    field.set_user_validity(true);
    field.dispatch_event(DOM::Event::create(EventNames::change, { .bubbles = true }, HighResolutionTime::current_high_resolution_time(relevant_global_object(field))));
}

void fill_login_into_form_of(HTMLInputElement& input, String const& username, String const& password)
{
    auto fields = login_fields_containing(input);
    if (!fields.has_value())
        return;

    // The password goes into the focused password field, or else the first that is not for a new password.
    GC::Ptr<HTMLInputElement> password_field;
    if (input.type_state() == TypeAttributeState::Password)
        password_field = input;
    for (auto password : fields->passwords) {
        if (!password_field && !has_autofill_field_name(password, u"new-password"sv))
            password_field = password;
    }
    if (!password_field)
        password_field = fields->passwords.first();

    // NB: The events can run script that changes the form, so the fields are the ones found before any of them.
    if (fields->username)
        fill_field(*fields->username, Utf16String::from_utf8(username));
    fill_field(*password_field, Utf16String::from_utf8(password));
}

}
