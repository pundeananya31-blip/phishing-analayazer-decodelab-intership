import tkinter as tk
from tkinter import scrolledtext, messagebox
import re





# -------------------- COLORS --------------------

BG = "#F4F6FF"
HEADER = "#6C5CE7"
BLUE = "#0984E3"
PURPLE = "#8E44AD"
PINK = "#E84393"
GREEN = "#00B894"
YELLOW = "#FDCB6E"
RED = "#D63031"
ORANGE = "#E17055"

WHITE = "#FFFFFF"
DARK = "#2D3436"
GREY = "#636E72"

LIGHT_BLUE = "#EAF4FF"
LIGHT_PINK = "#FFF0F7"
LIGHT_GREEN = "#E9FFF5"
LIGHT_RED = "#FFECEC"


# ============================================================
#                  PHISHING KEYWORDS
# ============================================================

PHISHING_KEYWORDS = [
    "urgent",
    "verify now",
    "verify your account",
    "verify",
    "account blocked",
    "account suspended",
    "click here",
    "click the link",
    "password",
    "otp",
    "pin",
    "cvv",
    "winner",
    "you won",
    "prize",
    "lottery",
    "claim now",
    "limited time",
    "security alert",
    "confirm your identity",
    "update your account",
    "login immediately",
    "free money",
    "refund",
    "reward"
]


# ============================================================
#                    ANALYZE FUNCTION
# ============================================================

def analyze_message():

    message = message_box.get("1.0", tk.END).strip()

    # Empty message check
    if not message:

        messagebox.showwarning(
            "⚠️ Warning",
            "Please enter an email or message first."
        )

        return


    score = 0
    red_flags = []


    # ========================================================
    # 1. SUSPICIOUS KEYWORDS
    # ========================================================

    found_keywords = []

    for keyword in PHISHING_KEYWORDS:

        if keyword.lower() in message.lower():

            if keyword not in found_keywords:
                found_keywords.append(keyword)


    if found_keywords:

        score += min(len(found_keywords), 5)

        red_flags.append(
            "🔑 Suspicious Keywords:\n   "
            + ", ".join(found_keywords)
        )


    # ========================================================
    # 2. SUSPICIOUS URL DETECTION
    # ========================================================

    urls = re.findall(
        r"(https?://[^\s]+|www\.[^\s]+)",
        message,
        re.IGNORECASE
    )


    if urls:

        score += 2

        red_flags.append(
            "🔗 Suspicious Link Detected:\n   "
            + "\n   ".join(urls)
        )


    # ========================================================
    # 3. URGENT LANGUAGE
    # ========================================================

    urgent_words = [
        "urgent",
        "immediately",
        "within 24 hours",
        "within 1 hour",
        "act now",
        "as soon as possible",
        "don't delay"
    ]


    found_urgent = []

    for word in urgent_words:

        if word.lower() in message.lower():

            found_urgent.append(word)


    if found_urgent:

        score += 2

        red_flags.append(
            "⚡ Urgent Language:\n   "
            + ", ".join(found_urgent)
        )


    # ========================================================
    # 4. SENSITIVE INFORMATION REQUEST
    # ========================================================

    sensitive_words = [
        "password",
        "otp",
        "pin",
        "cvv",
        "credit card",
        "debit card",
        "bank account",
        "username"
    ]


    found_sensitive = []

    for word in sensitive_words:

        if word.lower() in message.lower():

            found_sensitive.append(word)


    if found_sensitive:

        score += 2

        red_flags.append(
            "🔐 Sensitive Information Requested:\n   "
            + ", ".join(found_sensitive)
        )


    # ========================================================
    # 5. SUSPICIOUS PRIZE / REWARD
    # ========================================================

    reward_words = [
        "you won",
        "winner",
        "prize",
        "lottery",
        "reward",
        "free money",
        "claim now"
    ]


    found_rewards = []

    for word in reward_words:

        if word.lower() in message.lower():

            found_rewards.append(word)


    if found_rewards:

        score += 2

        red_flags.append(
            "🎁 Suspicious Prize / Reward:\n   "
            + ", ".join(found_rewards)
        )


    # ========================================================
    # 6. FINAL RESULT
    # ========================================================

    if score >= 5:

        result = "🚨 PHISHING DETECTED"

        result_color = RED

        result_background = LIGHT_RED

        explanation = (
            "This message is likely a phishing attempt. "
            "Multiple red flags were detected. "
            "Do not click suspicious links or share "
            "passwords, OTPs or banking information."
        )


    elif score >= 2:

        result = "⚠️ SUSPICIOUS MESSAGE"

        result_color = "#D68910"

        result_background = "#FFF8E1"

        explanation = (
            "This message contains some suspicious indicators. "
            "Verify the sender and website before taking any action."
        )


    else:

        result = "✅ LIKELY LEGITIMATE"

        result_color = GREEN

        result_background = LIGHT_GREEN

        explanation = (
            "No major phishing indicators were detected. "
            "However, always verify unexpected messages carefully."
        )


    # ========================================================
    # UPDATE RESULT BOX
    # ========================================================

    result_box.config(
        state=tk.NORMAL,
        bg=result_background
    )

    result_box.delete(
        "1.0",
        tk.END
    )


    # RESULT

    result_box.insert(
        tk.END,
        result + "\n\n",
        "result"
    )


    # SCORE

    result_box.insert(
        tk.END,
        f"📊 Risk Score: {score}\n\n",
        "score"
    )


    # RED FLAGS TITLE

    result_box.insert(
        tk.END,
        "🚩 RED FLAGS FOUND\n\n",
        "heading"
    )


    # RED FLAGS

    if red_flags:

        for flag in red_flags:

            result_box.insert(
                tk.END,
                flag + "\n\n"
            )

    else:

        result_box.insert(
            tk.END,
            "✓ No major red flags found.\n\n"
        )


    # EXPLANATION

    result_box.insert(
        tk.END,
        "💡 WHY IS THIS MESSAGE UNSAFE?\n\n",
        "heading"
    )


    result_box.insert(
        tk.END,
        explanation
    )


    # TEXT COLORS

    result_box.tag_config(
        "result",
        foreground=result_color,
        font=("Arial", 20, "bold")
    )


    result_box.tag_config(
        "score",
        foreground=BLUE,
        font=("Arial", 14, "bold")
    )


    result_box.tag_config(
        "heading",
        foreground=PINK,
        font=("Arial", 12, "bold")
    )


    result_box.config(
        state=tk.DISABLED
    )


# ============================================================
#                    CLEAR FUNCTION
# ============================================================

def clear_message():

    message_box.delete(
        "1.0",
        tk.END
    )


    result_box.config(
        state=tk.NORMAL
    )


    result_box.delete(
        "1.0",
        tk.END
    )


    result_box.insert(
        tk.END,
        "📊 Your phishing analysis result will appear here..."
    )


    result_box.config(
        state=tk.DISABLED,
        bg=LIGHT_PINK
    )


# ============================================================
#                  MAIN WINDOW
# ============================================================

root = tk.Tk()

root.title(
    "Phishing Awareness Analyzer"
)

root.geometry(
    "1000x760"
)

root.configure(
    bg=BG
)

root.resizable(
    False,
    False
)


# ============================================================
#                       HEADER
# ============================================================

header = tk.Frame(
    root,
    bg=HEADER,
    height=120
)

header.pack(
    fill="x"
)

header.pack_propagate(
    False
)


title = tk.Label(
    header,
    text="🛡️ PHISHING AWARENESS ANALYZER",
    font=("Arial", 26, "bold"),
    bg=HEADER,
    fg=WHITE
)

title.pack(
    pady=(20, 5)
)


subtitle = tk.Label(
    header,
    text="Cybersecurity Threat Detection System",
    font=("Arial", 12),
    bg=HEADER,
    fg=WHITE
)

subtitle.pack()


# ============================================================
#                     INPUT CARD
# ============================================================

input_card = tk.Frame(
    root,
    bg=WHITE
)

input_card.pack(
    padx=40,
    pady=20,
    fill="x"
)


input_title = tk.Label(
    input_card,
    text="📧  Enter Email / Message",
    font=("Arial", 16, "bold"),
    bg=WHITE,
    fg=DARK
)

input_title.pack(
    anchor="w",
    padx=20,
    pady=(15, 8)
)


input_hint = tk.Label(
    input_card,
    text="Paste the email or message you want to analyze below.",
    font=("Arial", 10),
    bg=WHITE,
    fg=GREY
)

input_hint.pack(
    anchor="w",
    padx=20,
    pady=(0, 8)
)


message_box = scrolledtext.ScrolledText(
    input_card,
    width=105,
    height=8,
    font=("Arial", 11),
    bg=LIGHT_BLUE,
    fg=DARK,
    insertbackground=HEADER,
    relief="flat",
    wrap=tk.WORD
)

message_box.pack(
    padx=20,
    pady=(0, 18)
)


# ============================================================
#                       BUTTONS
# ============================================================

button_frame = tk.Frame(
    root,
    bg=BG
)

button_frame.pack(
    pady=5
)


analyze_button = tk.Button(
    button_frame,
    text="🔍  ANALYZE MESSAGE",
    command=analyze_message,
    font=("Arial", 12, "bold"),
    bg=BLUE,
    fg=WHITE,
    activebackground=HEADER,
    activeforeground=WHITE,
    relief="flat",
    padx=30,
    pady=12,
    cursor="hand2"
)

analyze_button.grid(
    row=0,
    column=0,
    padx=10
)


clear_button = tk.Button(
    button_frame,
    text="🗑️  CLEAR",
    command=clear_message,
    font=("Arial", 12, "bold"),
    bg=PINK,
    fg=WHITE,
    activebackground=PURPLE,
    activeforeground=WHITE,
    relief="flat",
    padx=40,
    pady=12,
    cursor="hand2"
)

clear_button.grid(
    row=0,
    column=1,
    padx=10
)


# ============================================================
#                    RESULT CARD
# ============================================================

result_card = tk.Frame(
    root,
    bg=WHITE
)

result_card.pack(
    padx=40,
    pady=20,
    fill="both",
    expand=True
)


result_title = tk.Label(
    result_card,
    text="📊  Analysis Result",
    font=("Arial", 16, "bold"),
    bg=WHITE,
    fg=DARK
)

result_title.pack(
    anchor="w",
    padx=20,
    pady=(15, 8)
)


result_box = scrolledtext.ScrolledText(
    result_card,
    width=105,
    height=12,
    font=("Arial", 11),
    bg=LIGHT_PINK,
    fg=DARK,
    relief="flat",
    wrap=tk.WORD
)

result_box.pack(
    padx=20,
    pady=(0, 15)
)


result_box.insert(
    tk.END,
    "📊 Your phishing analysis result will appear here..."
)


result_box.config(
    state=tk.DISABLED
)


# ============================================================
#                        FOOTER
# ============================================================

footer = tk.Label(
    root,
    text="Cyber Security Project 3  •  Phishing Awareness Analysis",
    font=("Arial", 9),
    bg=BG,
    fg=GREY
)

footer.pack(
    pady=(0, 10)
)


# ============================================================
#                     START PROGRAM
# ============================================================

root.mainloop()