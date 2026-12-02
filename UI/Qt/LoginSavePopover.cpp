/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <UI/Qt/ChromeStyle.h>
#include <UI/Qt/Icon.h>
#include <UI/Qt/LoginSavePopover.h>
#include <UI/Qt/Theme.h>

#include <QHBoxLayout>
#include <QHideEvent>
#include <QKeyEvent>
#include <QLabel>
#include <QPushButton>
#include <QShowEvent>
#include <QTimer>
#include <QVBoxLayout>

namespace Ladybird {

static constexpr int LOGIN_SAVE_PROMPT_WIDTH = 352;

// The prompt is laid out like a permission prompt: an icon in a tile before the question, and the answers below, of
// which saving is the primary one.
LoginSavePopover::LoginSavePopover(QWidget* parent)
    : Popover(parent)
{
    setAccessibleName("Save password");
    card().setObjectName("LadybirdLoginSavePrompt");
    card().setFixedWidth(LOGIN_SAVE_PROMPT_WIDTH);

    auto* layout = new QVBoxLayout(&card());
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(6);

    auto* header = new QHBoxLayout;
    header->setSpacing(12);
    m_icon_tile = new QLabel(&card());
    m_icon_tile->setObjectName("LadybirdLoginSavePromptIcon");
    m_icon_tile->setFixedSize(32, 32);
    m_icon_tile->setAlignment(Qt::AlignCenter);
    header->addWidget(m_icon_tile, 0, Qt::AlignTop);
    m_title = new QLabel(&card());
    m_title->setObjectName("LadybirdLoginSavePromptTitle");
    m_title->setTextFormat(Qt::PlainText);
    m_title->setWordWrap(true);
    header->addWidget(m_title, 1);
    layout->addLayout(header);

    layout->addSpacing(8);
    auto add_button = [&](char const* name, QString const& text, WebView::LoginSaveAnswer answer) {
        auto* button = new QPushButton(text, &card());
        button->setObjectName(name);
        // NB: The platform style lays out a push button by a frame of its own rather than by the button, which would
        //     make it overlap its neighbors.
        button->setAttribute(Qt::WA_LayoutUsesWidgetRect);
        QObject::connect(button, &QPushButton::clicked, this, [this, answer] { finish(answer); });
        layout->addWidget(button);
        return button;
    };
    m_save_button = add_button("LadybirdLoginSavePromptSave", QStringLiteral("Save"), WebView::LoginSaveAnswer::Save);
    m_save_button->setDefault(true);
    m_never_button = add_button("LadybirdLoginSavePromptNever", QStringLiteral("Never for this site"), WebView::LoginSaveAnswer::NeverForSite);
    add_button("LadybirdLoginSavePromptNotNow", QStringLiteral("Not now"), WebView::LoginSaveAnswer::NotNow);

    update_icon();
}

LoginSavePopover::~LoginSavePopover()
{
    if (auto on_answer = AK::move(m_on_answer))
        on_answer(WebView::LoginSaveAnswer::NotNow);
}

void LoginSavePopover::update_chrome_style(QPalette const& palette)
{
    setPalette(palette);
    setStyleSheet(ChromeStyle::login_save_prompt_style_sheet(palette));
    update_icon();
}

void LoginSavePopover::update_icon()
{
    m_icon_tile->setPixmap(create_chrome_icon(ChromeIcon::Passkey, Theme::panel().link).pixmap(QSize(18, 18), devicePixelRatioF()));
}

void LoginSavePopover::ask(QString const& host, QString const& username, bool is_update, WebView::LoginSaveCallback on_answer)
{
    if (auto previous = AK::move(m_on_answer))
        previous(WebView::LoginSaveAnswer::NotNow);
    ++m_question_serial;
    m_on_answer = AK::move(on_answer);

    auto verb = is_update ? QStringLiteral("Update") : QStringLiteral("Save");
    m_title->setText(username.isEmpty()
            ? QStringLiteral("%1 password on %2?").arg(verb, host)
            : QStringLiteral("%1 password for %2 on %3?").arg(verb, username, host));
    m_save_button->setText(verb);
    // NB: A saved login already shows that the user wants its site's logins saved.
    m_never_button->setVisible(!is_update);
    adjustSize();

    if (m_suspended)
        return;
    if (!isVisible()) {
        show();
        return;
    }
    m_save_button->setFocus();
    if (on_shown)
        on_shown();
}

void LoginSavePopover::suspend()
{
    m_suspended = true;
    hide();
}

void LoginSavePopover::resume()
{
    m_suspended = false;
    if (m_on_answer)
        show();
}

void LoginSavePopover::keyPressEvent(QKeyEvent* event)
{
    switch (event->key()) {
    case Qt::Key_Escape:
        finish(WebView::LoginSaveAnswer::NotNow);
        return;
    case Qt::Key_Return:
    case Qt::Key_Enter:
        if (auto* button = qobject_cast<QPushButton*>(focusWidget()))
            button->click();
        else
            m_save_button->click();
        return;
    default:
        break;
    }
    Popover::keyPressEvent(event);
}

void LoginSavePopover::showEvent(QShowEvent* event)
{
    Popover::showEvent(event);
    m_save_button->setFocus();
    if (on_shown)
        on_shown();
}

void LoginSavePopover::hideEvent(QHideEvent* event)
{
    Popover::hideEvent(event);

    // A popover hides itself when the user clicks outside it, which answers "Not now". Qt also closes a popup as its
    // window goes inactive, before it says so, so the prompt waits a turn to see whether it was suspended instead.
    if (m_suspended || !m_on_answer)
        return;
    QTimer::singleShot(0, this, [this, question_serial = m_question_serial] {
        if (m_question_serial == question_serial && !m_suspended && !isVisible())
            finish(WebView::LoginSaveAnswer::NotNow);
    });
}

void LoginSavePopover::finish(WebView::LoginSaveAnswer answer)
{
    auto on_answer = AK::move(m_on_answer);
    if (!on_answer)
        return;
    ++m_question_serial;
    hide();
    on_answer(answer);
}

}
