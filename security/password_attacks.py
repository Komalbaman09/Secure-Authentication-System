
from werkzeug.security import generate_password_hash, check_password_hash


def dictionary_attack(password_hash):
    common_passwords = [
        "password",
        "123456",
        "admin123",
        "welcome123",
        "qwerty",
        "letmein"
    ]

    for password in common_passwords:
        if check_password_hash(password_hash, password):
            return {
                "success": True,
                "password": password
            }

    return {
        "success": False,
        "password": None
    }


def brute_force_simulation(password_hash):
    attempts = [
        "123456",
        "password",
        "admin123",
        "welcome123",
        "SecurePass123!"
    ]

    results = []

    for index, password in enumerate(attempts, start=1):
        matched = check_password_hash(password_hash, password)

        results.append({
            "attempt": index,
            "password_tested": password,
            "result": "Success" if matched else "Failed"
        })

        if matched:
            break

    return results


if __name__ == "__main__":
    sample_hash = generate_password_hash(
        "SecurePass123!",
        method="scrypt"
    )

    print("DICTIONARY ATTACK DEMONSTRATION")
    print(dictionary_attack(sample_hash))

    print("\nBRUTE FORCE SIMULATION")
    for result in brute_force_simulation(sample_hash):
        print(result)
