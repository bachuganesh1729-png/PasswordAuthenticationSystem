import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.Scanner;

// Main class
public class PasswordAuthenticationSystem {

    static Scanner sc = new Scanner(System.in);

    static final int MAX_ATTEMPTS = 3;

    // User class
    static class User {
        String username;
        String salt;
        String passwordHash;
        int failedAttempts;
        boolean locked;

        User(String username, String salt, String passwordHash) {
            this.username = username;
            this.salt = salt;
            this.passwordHash = passwordHash;
            this.failedAttempts = 0;
            this.locked = false;
        }

        // Compares hashes in constant time
        boolean verifyPassword(String password) {
            String attempt = hashPassword(password, salt);
            return MessageDigest.isEqual(
                    attempt.getBytes(StandardCharsets.UTF_8),
                    passwordHash.getBytes(StandardCharsets.UTF_8));
        }
    }

    // Result class
    static class ValidationResult {
        boolean valid;
        ArrayList<String> reasons = new ArrayList<>();

        ValidationResult(boolean valid) {
            this.valid = valid;
        }
    }

    // Parent class
    static abstract class PasswordRule {
        int id;
        String name;
        String type;
        String description;

        PasswordRule(int id, String name, String type,
                     String description) {
            this.id = id;
            this.name = name;
            this.type = type;
            this.description = description;
        }

        // Polymorphic method
        abstract ValidationResult validate(String password,
                                           String username);

        void display() {
            System.out.println("\nRule ID: " + id);
            System.out.println("Name: " + name);
            System.out.println("Type: " + type);
            System.out.println("Description: " + description);
        }
    }

    // Child class 1
    static class LengthRule extends PasswordRule {

        int minLength;
        int maxLength;

        LengthRule(int id, String name,
                   int minLength, int maxLength) {
            super(id, name, "Length",
                    "Password must contain " + minLength
                    + " to " + maxLength + " characters.");
            this.minLength = minLength;
            this.maxLength = maxLength;
        }

        @Override
        ValidationResult validate(String password, String username) {
            ValidationResult result = new ValidationResult(true);

            if (password.length() < minLength) {
                result.valid = false;
                result.reasons.add(
                        "Password is shorter than "
                        + minLength + " characters.");
            }

            if (password.length() > maxLength) {
                result.valid = false;
                result.reasons.add(
                        "Password is longer than "
                        + maxLength + " characters.");
            }

            return result;
        }
    }

    // Child class 2
    static class CharacterRule extends PasswordRule {

        boolean needUpper;
        boolean needLower;
        boolean needDigit;
        boolean needSpecial;

        CharacterRule(int id, String name, String description,
                      boolean needUpper, boolean needLower,
                      boolean needDigit, boolean needSpecial) {
            super(id, name, "Complexity", description);
            this.needUpper = needUpper;
            this.needLower = needLower;
            this.needDigit = needDigit;
            this.needSpecial = needSpecial;
        }

        @Override
        ValidationResult validate(String password, String username) {
            ValidationResult result = new ValidationResult(true);

            boolean hasUpper = false;
            boolean hasLower = false;
            boolean hasDigit = false;
            boolean hasSpecial = false;

            for (char c : password.toCharArray()) {
                if (Character.isUpperCase(c)) {
                    hasUpper = true;
                } else if (Character.isLowerCase(c)) {
                    hasLower = true;
                } else if (Character.isDigit(c)) {
                    hasDigit = true;
                } else if (!Character.isWhitespace(c)) {
                    hasSpecial = true;
                }
            }

            if (needUpper && !hasUpper) {
                result.valid = false;
                result.reasons.add("No uppercase letter found.");
            }

            if (needLower && !hasLower) {
                result.valid = false;
                result.reasons.add("No lowercase letter found.");
            }

            if (needDigit && !hasDigit) {
                result.valid = false;
                result.reasons.add("No digit found.");
            }

            if (needSpecial && !hasSpecial) {
                result.valid = false;
                result.reasons.add("No special character found.");
            }

            return result;
        }
    }

    // Child class 3
    static class RestrictionRule extends PasswordRule {

        RestrictionRule(int id, String name) {
            super(id, name, "Restriction",
                    "No spaces, no common passwords and "
                    + "must not contain the username.");
        }

        @Override
        ValidationResult validate(String password, String username) {
            ValidationResult result = new ValidationResult(true);

            if (password.contains(" ")) {
                result.valid = false;
                result.reasons.add("Password must not contain spaces.");
            }

            if (commonPasswords.contains(password.toLowerCase())) {
                result.valid = false;
                result.reasons.add(
                        "Password is too common and easy to guess.");
            }

            if (!username.isEmpty() && password.toLowerCase()
                    .contains(username.toLowerCase())) {
                result.valid = false;
                result.reasons.add(
                        "Password must not contain the username.");
            }

            return result;
        }
    }

    // ArrayList stores user records
    static ArrayList<User> users = new ArrayList<>();

    // ArrayList stores password rules
    static ArrayList<PasswordRule> rules = new ArrayList<>();

    // HashSet stores unique rule categories
    static HashSet<String> categories = new HashSet<>();

    // HashSet stores common weak passwords for fast lookup
    static HashSet<String> commonPasswords = new HashSet<>();

    // Add password rules and weak passwords
    static void loadRules() {

        rules.add(new LengthRule(1, "Password Length Rule", 8, 20));

        rules.add(new CharacterRule(2, "Letter Case Rule",
                "Password must contain uppercase and lowercase letters.",
                true, true, false, false));

        rules.add(new CharacterRule(3, "Digit and Symbol Rule",
                "Password must contain a digit and a special character.",
                false, false, true, true));

        rules.add(new RestrictionRule(4, "Restricted Content Rule"));

        for (PasswordRule r : rules) {
            categories.add(r.type);
        }

        String[] weak = {"password", "password1", "password@123",
                "admin@123", "qwerty123", "welcome@123",
                "letmein123", "abc@12345", "iloveyou1", "12345678"};

        for (String w : weak) {
            commonPasswords.add(w);
        }
    }

    // Generates a random salt
    static String generateSalt() {
        byte[] bytes = new byte[16];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    // Hashes salt + password using SHA-256
    static String hashPassword(String password, String salt) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(
                    (salt + password).getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    // Exception handling for integer input
    static int readInt(String message) {
        while (true) {
            try {
                System.out.print(message);
                int value = Integer.parseInt(sc.nextLine().trim());
                return value;
            } catch (NumberFormatException e) {
                System.out.println(
                        "Invalid input! Please enter a valid number.");
            }
        }
    }

    // Read a non-empty line
    static String readText(String message) {
        System.out.print(message);
        String text = sc.nextLine().trim();

        while (text.isEmpty()) {
            System.out.print("Input cannot be empty. Enter again: ");
            text = sc.nextLine().trim();
        }

        return text;
    }

    // Find a user by username
    static User findUser(String username) {
        for (User u : users) {
            if (u.username.equalsIgnoreCase(username)) {
                return u;
            }
        }
        return null;
    }

    // Run every rule on a password and print the report
    static boolean checkPasswordStrength(String password,
                                         String username) {

        System.out.println("\n================================");
        System.out.println("   PASSWORD VALIDATION REPORT");
        System.out.println("================================");

        boolean allPassed = true;

        for (PasswordRule r : rules) {

            // Runtime polymorphism
            ValidationResult result = r.validate(password, username);

            System.out.println("\nRule: " + r.name);

            if (result.valid) {
                System.out.println("Status: PASSED");
            } else {
                allPassed = false;
                System.out.println("Status: FAILED");
                System.out.println("Unmet Requirements:");

                for (String reason : result.reasons) {
                    System.out.println("- " + reason);
                }
            }
        }

        System.out.println("\n================================");

        if (allPassed) {
            System.out.println("Password meets all the rules.");
        } else {
            System.out.println("Password is too weak. Try again.");
        }

        System.out.println("================================");

        return allPassed;
    }

    // Register a new user
    static void registerUser() {

        System.out.println("\n--- USER REGISTRATION ---");

        String username = readText("Enter username: ");

        while (username.contains(" ") || findUser(username) != null) {
            if (username.contains(" ")) {
                System.out.println("Username must not contain spaces.");
            } else {
                System.out.println("Username already exists.");
            }
            username = readText("Enter a different username: ");
        }

        String password = readText("Enter password: ");

        if (!checkPasswordStrength(password, username)) {
            System.out.println("Registration cancelled.");
            return;
        }

        String confirm = readText("Confirm password: ");

        if (!confirm.equals(password)) {
            System.out.println("Passwords do not match. "
                    + "Registration cancelled.");
            return;
        }

        String salt = generateSalt();
        users.add(new User(username, salt,
                hashPassword(password, salt)));

        System.out.println("\nRegistration successful! "
                + "Welcome, " + username + ".");
    }

    // Login with limited attempts
    static void loginUser() {

        System.out.println("\n--- USER LOGIN ---");

        String username = readText("Enter username: ");
        User user = findUser(username);

        if (user == null) {
            System.out.println("Login failed: user not found.");
            return;
        }

        if (user.locked) {
            System.out.println("Account is locked. "
                    + "Too many failed attempts.");
            return;
        }

        while (!user.locked) {

            String password = readText("Enter password: ");

            if (user.verifyPassword(password)) {
                user.failedAttempts = 0;
                System.out.println("\nLogin successful! "
                        + "Welcome back, " + user.username + ".");
                return;
            }

            user.failedAttempts++;

            if (user.failedAttempts >= MAX_ATTEMPTS) {
                user.locked = true;
                System.out.println("Incorrect password. "
                        + "Account has been LOCKED.");
            } else {
                System.out.println("Incorrect password. Attempts left: "
                        + (MAX_ATTEMPTS - user.failedAttempts));
            }
        }
    }

    // Change the password of an existing user
    static void changePassword() {

        System.out.println("\n--- CHANGE PASSWORD ---");

        String username = readText("Enter username: ");
        User user = findUser(username);

        if (user == null) {
            System.out.println("User not found.");
            return;
        }

        if (user.locked) {
            System.out.println("Account is locked. "
                    + "Password cannot be changed.");
            return;
        }

        String oldPassword = readText("Enter current password: ");

        if (!user.verifyPassword(oldPassword)) {
            System.out.println("Current password is incorrect.");
            return;
        }

        String newPassword = readText("Enter new password: ");

        if (newPassword.equals(oldPassword)) {
            System.out.println("New password must be different "
                    + "from the current password.");
            return;
        }

        if (!checkPasswordStrength(newPassword, user.username)) {
            System.out.println("Password change cancelled.");
            return;
        }

        user.salt = generateSalt();
        user.passwordHash = hashPassword(newPassword, user.salt);

        System.out.println("\nPassword changed successfully!");
    }

    // Display all password rules
    static void viewRules() {

        System.out.println("\n--- PASSWORD RULES ---");

        for (PasswordRule r : rules) {
            r.display();
            System.out.println("-----------------------------");
        }
    }

    // Display unique rule categories
    static void viewCategories() {

        System.out.println("\n--- RULE CATEGORIES ---");

        for (String category : categories) {
            System.out.println(category);
        }
    }

    // Display registered users (hashes are never shown)
    static void viewUsers() {

        System.out.println("\n--- REGISTERED USERS ---");

        if (users.isEmpty()) {
            System.out.println("No users registered yet.");
            return;
        }

        for (User u : users) {
            System.out.println(u.username + " - "
                    + (u.locked ? "LOCKED" : "ACTIVE"));
        }
    }

    // Main menu
    static void displayMenu() {

        System.out.println("\n==================================");
        System.out.println("   PASSWORD AUTHENTICATION SYSTEM");
        System.out.println("==================================");
        System.out.println("1. Register New User");
        System.out.println("2. Login");
        System.out.println("3. Change Password");
        System.out.println("4. View Password Rules");
        System.out.println("5. View Rule Categories");
        System.out.println("6. View Registered Users");
        System.out.println("0. Exit");
        System.out.println("==================================");
    }

    public static void main(String[] args) {

        loadRules();

        System.out.println(
                "\nWelcome to Password Authentication System!");

        int choice;

        do {
            displayMenu();
            choice = readInt("Enter your choice: ");

            switch (choice) {

                case 1:
                    registerUser();
                    break;

                case 2:
                    loginUser();
                    break;

                case 3:
                    changePassword();
                    break;

                case 4:
                    viewRules();
                    break;

                case 5:
                    viewCategories();
                    break;

                case 6:
                    viewUsers();
                    break;

                case 0:
                    System.out.println(
                            "Thank you for using our system!");
                    break;

                default:
                    System.out.println(
                            "Invalid choice! Please try again.");
            }

        } while (choice != 0);

        sc.close();
    }
}
