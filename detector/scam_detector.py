
import re


# Rules used to identify suspicious language.
# Each category contributes points only once.

RULES = {
    "urgency": {
        "weight": 20,
        "patterns": [
            r"\bimmediately\b",
            r"\bact now\b",
            r"\burgent\b"
        ]
    },
    "fear": {
        "weight": 25,
        "patterns": [
            r"\bcomputer is infected\b",
            r"\bcritical virus\b",
            r"\bprevent damage\b"
        ]
    },
    "remote_access": {
        "weight": 30,
        "patterns": [
            r"\bremote access\b",
            r"\bremote control\b",
            r"\binstall remote software\b"
        ]
    },
    "payment": {
        "weight": 30,
        "patterns": [
            r"\bpayment required\b",
            r"\bcredit card\b",
            r"\brepair fee\b"
        ]
    },
    "false_authority": {
        "weight": 20,
        "patterns": [
            r"\bofficial support\b",
            r"\bsupport technician\b",
            r"\bsecurity department\b"
        ]
    }
}


def analyze_message(message):
    """
    Analyze text for simulated tech support scam indicators.

    Returns:
        {
            "score": int,
            "classification": str,
            "indicators": list[str]
        }
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string")

    score = 0
    indicators = []

    for category, rule in RULES.items():

        matched = any(
            re.search(pattern, message, re.IGNORECASE)
            for pattern in rule["patterns"]
        )

        if matched:
            score += rule["weight"]
            indicators.append(category)

    score = min(score, 100)

    if score >= 40:
        classification = "Suspicious"
    else:
        classification = "Not flagged"

    return {
        "score": score,
        "classification": classification,
        "indicators": indicators
    }


def main():
    print("====================================")
    print(" MAC246 TECH SUPPORT SCAM DETECTOR")
    print("====================================")
    print("Enter a message to analyze.")
    print("Type 'exit' to quit.")

    while True:
        message = input("\nEnter message: ")

        if message.strip().lower() == "exit":
            print("Exiting detector.")
            break

        result = analyze_message(message)

        print("\n--- Analysis Results ---")
        print("Risk score:", result["score"], "/100")
        print("Classification:", result["classification"])
        print("Detected indicators:", result["indicators"])


if __name__ == "__main__":
    main()
