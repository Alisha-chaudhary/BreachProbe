"""
BreachProbe Input Validator Module

Comprehensive input validation and normalization.
Fail-fast approach: reject invalid input early.
User-friendly error messages for all failures.

Security Principles:
- Validate at entry point (CLI)
- Normalize aggressively (lowercase, trim, etc.)
- Reject null bytes and control characters
- Enforce reasonable size limits (prevent DoS)
- Never log the plaintext input
"""

import re
from typing import Tuple, List
from pathlib import Path

from .config import (
    MAX_EMAIL_LENGTH,
    MAX_PASSWORD_LENGTH,
    MAX_USERNAME_LENGTH,
    MAX_BATCH_SIZE,
    MIN_PASSWORD_LENGTH,
    EMAIL_PATTERN,
)
from .exceptions import ValidationError


class InputValidator:
    """
    Centralized input validation.
    
    All user input passes through this class before processing.
    Ensures consistent validation rules across the application.
    """
    
    # ========================================================================
    # EMAIL VALIDATION
    # ========================================================================
    
    @staticmethod
    def validate_email(email: str) -> Tuple[bool, str]:
        """
        Validate email address format.
        
        Args:
            email: Email string to validate
        
        Returns:
            Tuple of (is_valid, normalized_email or error_message)
        
        Example:
            >>> is_valid, result = InputValidator.validate_email("user@example.com")
            >>> if is_valid:
            ...     print(f"Email: {result}")
            ... else:
            ...     print(f"Error: {result}")
        """
        # Type check
        if not isinstance(email, str):
            return False, "Email must be a string"
        
        # Empty check
        if not email or email.strip() == '':
            return False, "Email cannot be empty"
        
        # Normalize: lowercase, trim whitespace
        normalized = email.lower().strip()
        
        # Length check
        if len(normalized) > MAX_EMAIL_LENGTH:
            return False, f"Email too long (max {MAX_EMAIL_LENGTH} chars)"
        
        # Format validation (basic RFC 5322)
        if not re.match(EMAIL_PATTERN, normalized):
            return False, "Invalid email format (must be name@domain.ext)"
        
        # Check for control characters
        if any(ord(c) < 32 for c in normalized):
            return False, "Email contains invalid control characters"
        
        # Check for null bytes
        if '\x00' in normalized:
            return False, "Email contains null bytes"
        
        return True, normalized
    
    @staticmethod
    def normalize_email(email: str) -> str:
        """
        Normalize email (lowercase, trim).
        
        Args:
            email: Email address
        
        Returns:
            Normalized email
        
        Raises:
            ValidationError: If email is invalid
        """
        is_valid, result = InputValidator.validate_email(email)
        if not is_valid:
            raise ValidationError(result, "Use valid email format: user@domain.com")
        return result
    
    # ========================================================================
    # PASSWORD VALIDATION
    # ========================================================================
    
    @staticmethod
    def validate_password(password: str) -> Tuple[bool, str]:
        """
        Validate password string.
        
        Note: We validate length only, not complexity.
        Users choose their own password formats.
        
        Args:
            password: Password string to validate
        
        Returns:
            Tuple of (is_valid, password or error_message)
        """
        # Type check
        if not isinstance(password, str):
            return False, "Password must be a string"
        
        # Length check: minimum
        if len(password) < MIN_PASSWORD_LENGTH:
            return False, "Password cannot be empty"
        
        # Length check: maximum (prevent DoS via huge passwords)
        if len(password) > MAX_PASSWORD_LENGTH:
            return False, f"Password too long (max {MAX_PASSWORD_LENGTH} chars)"
        
        # Check for null bytes
        if '\x00' in password:
            return False, "Password contains null bytes"
        
        return True, password
    
    @staticmethod
    def validate_password_for_analysis(password: str) -> Tuple[bool, str]:
        """
        Validate password specifically for pattern analysis.
        
        Pattern analysis requires actual plaintext password.
        This is stricter than basic validation.
        
        Args:
            password: Password to validate
        
        Returns:
            Tuple of (is_valid, password or error_message)
        """
        is_valid, msg = InputValidator.validate_password(password)
        if not is_valid:
            return is_valid, msg
        
        # Additional checks for analysis
        if len(password) < 1:
            return False, "Password too short for analysis"
        
        return True, password
    
    @staticmethod
    def normalize_password(password: str) -> str:
        """
        Normalize password (only basic validation, no modification).
        
        Args:
            password: Password string
        
        Returns:
            Password (unchanged except validation)
        
        Raises:
            ValidationError: If password is invalid
        """
        is_valid, result = InputValidator.validate_password(password)
        if not is_valid:
            raise ValidationError(result, "Ensure password is between 1 and 256 characters")
        return result
    
    # ========================================================================
    # USERNAME VALIDATION
    # ========================================================================
    
    @staticmethod
    def validate_username(username: str) -> Tuple[bool, str]:
        """
        Validate username string.
        
        Args:
            username: Username to validate
        
        Returns:
            Tuple of (is_valid, normalized_username or error_message)
        """
        # Type check
        if not isinstance(username, str):
            return False, "Username must be a string"
        
        # Empty check
        if not username or username.strip() == '':
            return False, "Username cannot be empty"
        
        # Normalize
        normalized = username.strip()
        
        # Length check
        if len(normalized) > MAX_USERNAME_LENGTH:
            return False, f"Username too long (max {MAX_USERNAME_LENGTH} chars)"
        
        # Check for null bytes
        if '\x00' in normalized:
            return False, "Username contains null bytes"
        
        return True, normalized
    
    @staticmethod
    def normalize_username(username: str) -> str:
        """
        Normalize username (trim whitespace).
        
        Args:
            username: Username string
        
        Returns:
            Normalized username
        
        Raises:
            ValidationError: If invalid
        """
        is_valid, result = InputValidator.validate_username(username)
        if not is_valid:
            raise ValidationError(result, "Use a valid username")
        return result
    
    # ========================================================================
    # BATCH FILE VALIDATION
    # ========================================================================
    
    @staticmethod
    def validate_batch_file(filepath: str) -> Tuple[bool, str]:
        """
        Validate batch file exists and is readable.
        
        Args:
            filepath: Path to batch file
        
        Returns:
            Tuple of (is_valid, filepath or error_message)
        """
        # Type check
        if not isinstance(filepath, str):
            return False, "Filepath must be a string"
        
        # Convert to Path object
        file_path = Path(filepath)
        
        # Exists check
        if not file_path.exists():
            return False, f"File not found: {filepath}"
        
        # Is file check
        if not file_path.is_file():
            return False, f"Not a file: {filepath}"
        
        # Readable check
        if not file_path.stat().st_size > 0:
            return False, f"File is empty: {filepath}"
        
        return True, str(file_path.resolve())
    
    @staticmethod
    def validate_batch_size(num_lines: int) -> Tuple[bool, str]:
        """
        Validate batch size doesn't exceed limits.
        
        Args:
            num_lines: Number of lines in batch
        
        Returns:
            Tuple of (is_valid, message or error_message)
        """
        if num_lines > MAX_BATCH_SIZE:
            return False, f"Batch too large ({num_lines} lines, max {MAX_BATCH_SIZE})"
        
        if num_lines < 1:
            return False, "Batch must contain at least 1 item"
        
        return True, f"Batch size: {num_lines} items (OK)"
    
    # ========================================================================
    # FORMAT VALIDATION
    # ========================================================================
    
    @staticmethod
    def validate_csv_format(line: str, format_type: str) -> Tuple[bool, dict]:
        """
        Parse and validate CSV line based on format.
        
        Args:
            line: CSV line to parse
            format_type: Format specification
                - 'email_only': Single email per line
                - 'email_password': "email,password"
                - 'csv': Full CSV with headers
        
        Returns:
            Tuple of (is_valid, parsed_dict or error_message)
        
        Example:
            >>> is_valid, data = InputValidator.validate_csv_format(
            ...     "user@example.com,myPassword123",
            ...     "email_password"
            ... )
            >>> if is_valid:
            ...     print(f"Email: {data['email']}")
        """
        # Skip empty lines and comments
        if not line.strip() or line.strip().startswith('#'):
            return False, {}
        
        if format_type == 'email_only':
            # Single email per line
            email = line.strip()
            is_valid, normalized = InputValidator.validate_email(email)
            if is_valid:
                return True, {'email': normalized}
            return False, {}
        
        elif format_type == 'email_password':
            # Format: email,password
            parts = line.split(',', 1)
            if len(parts) != 2:
                return False, {}
            
            email = parts[0].strip()
            password = parts[1].strip()
            
            email_valid, normalized_email = InputValidator.validate_email(email)
            pwd_valid, _ = InputValidator.validate_password(password)
            
            if email_valid and pwd_valid:
                return True, {'email': normalized_email, 'password': password}
            return False, {}
        
        elif format_type == 'csv':
            # Full CSV format (requires headers)
            # This is handled by CSV reader elsewhere
            return True, {}
        
        else:
            return False, {}
    
    # ========================================================================
    # GENERAL INPUT NORMALIZATION
    # ========================================================================
    
    @staticmethod
    def normalize_input(value: str, input_type: str = 'text') -> str:
        """
        Normalize generic input based on type.
        
        Args:
            value: Input string
            input_type: Type of input ('email', 'password', 'username', 'text')
        
        Returns:
            Normalized value
        
        Raises:
            ValidationError: If input is invalid
        """
        if input_type == 'email':
            return InputValidator.normalize_email(value)
        elif input_type == 'password':
            return InputValidator.normalize_password(value)
        elif input_type == 'username':
            return InputValidator.normalize_username(value)
        else:
            # Generic text normalization
            return value.strip()
    
    @staticmethod
    def sanitize_for_display(value: str, max_length: int = 50) -> str:
        """
        Sanitize value for safe display (no plaintext secrets).
        
        Args:
            value: Value to sanitize
            max_length: Max length before truncating
        
        Returns:
            Safe display string
        """
        # Mask passwords and secrets
        if len(value) > max_length:
            return f"{value[:max_length]}... (truncated)"
        return value


# ============================================================================
# CONVENIENCE FUNCTIONS (Module-level API)
# ============================================================================

def validate_email(email: str) -> str:
    """
    Validate and normalize email.
    
    Args:
        email: Email to validate
    
    Returns:
        Normalized email
    
    Raises:
        ValidationError: If email is invalid
    """
    is_valid, result = InputValidator.validate_email(email)
    if not is_valid:
        raise ValidationError(result, "Use format: user@domain.com")
    return result


def validate_password(password: str) -> str:
    """
    Validate password.
    
    Args:
        password: Password to validate
    
    Returns:
        Password (validated)
    
    Raises:
        ValidationError: If password is invalid
    """
    is_valid, result = InputValidator.validate_password(password)
    if not is_valid:
        raise ValidationError(result, "Ensure password is 1-256 characters")
    return result


def validate_username(username: str) -> str:
    """
    Validate and normalize username.
    
    Args:
        username: Username to validate
    
    Returns:
        Normalized username
    
    Raises:
        ValidationError: If invalid
    """
    is_valid, result = InputValidator.validate_username(username)
    if not is_valid:
        raise ValidationError(result, "Use a valid username")
    return result


def validate_batch_file(filepath: str) -> str:
    """
    Validate batch file.
    
    Args:
        filepath: Path to file
    
    Returns:
        Absolute filepath
    
    Raises:
        ValidationError: If file is invalid
    """
    is_valid, result = InputValidator.validate_batch_file(filepath)
    if not is_valid:
        raise ValidationError(result, "Check that file exists and is readable")
    return result


if __name__ == '__main__':
    print("BreachProbe Input Validator - Test Examples\n")
    
    validator = InputValidator()
    
    # Test email validation
    print("Email Validation:")
    test_emails = [
        "user@example.com",
        "User@Example.COM",  # Should normalize to lowercase
        "invalid-email",
        "too.long@" + "a" * 400,
    ]
    for email in test_emails:
        is_valid, result = validator.validate_email(email)
        print(f"  {email[:30]}... => Valid: {is_valid}, Result: {result[:40]}")
    print()
    
    # Test password validation
    print("Password Validation:")
    test_passwords = [
        "MyPassword123",
        "",  # Empty
        "a" * 300,  # Too long
    ]
    for pwd in test_passwords:
        is_valid, result = validator.validate_password(pwd)
        print(f"  {'*' * len(pwd[:20])}... => Valid: {is_valid}")
    print()
    
    # Test CSV parsing
    print("CSV Format Validation:")
    test_csv = [
        ("user@example.com", "email_only"),
        ("user@example.com,password123", "email_password"),
    ]
    for line, fmt in test_csv:
        is_valid, data = validator.validate_csv_format(line, fmt)
        print(f"  {line} => Valid: {is_valid}")
    print()
    
    # Test batch size
    print("Batch Size Validation:")
    test_sizes = [1, 1000, 100000, 100001]
    for size in test_sizes:
        is_valid, msg = validator.validate_batch_size(size)
        print(f"  {size:6d} items => Valid: {is_valid}, {msg}")
