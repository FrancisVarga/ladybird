/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/Function.h>
#include <LibWebView/ViewImplementation.h>
#include <UI/Qt/Popover.h>

class QKeyEvent;
class QLabel;
class QPushButton;
class QShowEvent;

namespace Ladybird {

// Asks the user whether to save a login they submitted, or the new password of a saved one. Leaving the popover any
// other way than by its buttons (Escape, clicking outside it) answers "Not now". Each question gets exactly one answer.
class LoginSavePopover final : public Popover {
public:
    AK_ALLOC_WITH_KMALLOC;

    explicit LoginSavePopover(QWidget* parent);
    virtual ~LoginSavePopover() override;

    void update_chrome_style(QPalette const&);

    // A question that comes while another is open takes its place, and the one before is answered "Not now".
    void ask(QString const& host, QString const& username, bool is_update, WebView::LoginSaveCallback);

    // Hides the prompt while its tab isn't shown in the active window, without answering it.
    void suspend();
    void resume();

    // Runs each time the prompt comes up, so whoever shows it can place it by its anchor.
    Function<void()> on_shown;

private:
    virtual void keyPressEvent(QKeyEvent*) override;
    virtual void showEvent(QShowEvent*) override;
    virtual void hideEvent(QHideEvent*) override;

    void finish(WebView::LoginSaveAnswer);
    void update_icon();

    WebView::LoginSaveCallback m_on_answer;
    u64 m_question_serial { 0 };
    QLabel* m_icon_tile { nullptr };
    QLabel* m_title { nullptr };
    QPushButton* m_save_button { nullptr };
    QPushButton* m_never_button { nullptr };
    bool m_suspended { false };
};

}
