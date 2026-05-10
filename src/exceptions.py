"""
BreachProbe Custom Exceptions

Hierarchical exception structure for clear error handling
and user-friendly error messages.
"""


class BreachProbeError(Exception):
    """
    Base exception for all BreachProbe errors.
    
    All other exceptions inherit from this, allowing:
    ```
    try:
        breachprobe_operation()
    except BreachProbeError as e:
        handle_any_breachprobe_error(e)
    ```
    """
    
    def __init__(self, message: str, suggestion: str = None, error_code: int = 1):
        """
        Initialize exception with message and optional suggestion.
        
        Args:
            message: User-friendly error description
            suggestion: How to fix it (optional)
            error_code: Exit code to use (default 3 for errors)
        """
        self.message = message
        self.suggestion = suggestion
        self.error_code = error_code
        
        full_message = message
        if suggestion:
            full_message += f"\nSuggestion: {suggestion}"
        
        super().__init__(full_message)


class ValidationError(BreachProbeError):
    """
    Raised when input validation fails.
    
    Examples:
    - Invalid email format
    - Password too short/long
    - Malformed command-line arguments
    - Batch file contains invalid data
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize validation error.
        
        Args:
            message: What is wrong with the input?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Check email format, password length, and file path."
        super().__init__(message, suggestion, error_code=1)


class DatasetError(BreachProbeError):
    """
    Raised when dataset loading or processing fails.
    
    Examples:
    - Dataset file not found
    - Corrupted JSONL format
    - Missing required fields
    - Out of memory during loading
    - Hash checksum mismatch
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize dataset error.
        
        Args:
            message: What went wrong with the dataset?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Run 'breachprobe --update-datasets' to refresh data."
        super().__init__(message, suggestion, error_code=2)


class ScanError(BreachProbeError):
    """
    Raised when scan operation fails.
    
    Examples:
    - Hashing operation failed
    - Lookup in dataset failed
    - Pattern analysis encountered error
    - Risk scoring failed
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize scan error.
        
        Args:
            message: What failed during the scan?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Try again or check dataset integrity."
        super().__init__(message, suggestion, error_code=2)


class HashError(ScanError):
    """
    Raised when hashing operation fails.
    
    Inherits from ScanError since hashing is part of scanning.
    
    Examples:
    - Invalid input encoding
    - Hash algorithm unavailable
    - Input corruption during hashing
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize hash error.
        
        Args:
            message: What went wrong with hashing?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Ensure input is valid UTF-8 text."
        super().__init__(message, suggestion, error_code=2)


class PatternAnalysisError(ScanError):
    """
    Raised when pattern analysis fails.
    
    Inherits from ScanError since pattern analysis is part of scanning.
    
    Examples:
    - Pattern detection encountered invalid input
    - Pattern dataset is corrupted
    - Pattern matching failed
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize pattern analysis error.
        
        Args:
            message: What went wrong during pattern analysis?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Check that pattern datasets are valid."
        super().__init__(message, suggestion, error_code=2)


class BreachScanError(ScanError):
    """
    Raised when breach scanning fails.
    
    Inherits from ScanError since breach scanning is part of scanning.
    
    Examples:
    - Hash lookup failed
    - Dataset indices corrupted
    - Memory allocation failed during lookup
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize breach scan error.
        
        Args:
            message: What went wrong during breach scanning?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Check that breach datasets are loaded correctly."
        super().__init__(message, suggestion, error_code=2)


class RiskScoringError(ScanError):
    """
    Raised when risk scoring fails.
    
    Inherits from ScanError since risk scoring is part of scanning.
    
    Examples:
    - Invalid input to scoring algorithm
    - Weight calculation overflow
    - Threshold validation failed
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize risk scoring error.
        
        Args:
            message: What went wrong during risk scoring?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "This may be an internal error; please report it."
        super().__init__(message, suggestion, error_code=2)


class ConfigError(BreachProbeError):
    """
    Raised when configuration is invalid.
    
    Examples:
    - Missing required config file
    - Invalid config values
    - Environment variable parsing failed
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize config error.
        
        Args:
            message: What is wrong with the configuration?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Check your .env file and configuration settings."
        super().__init__(message, suggestion, error_code=1)


class FileOperationError(BreachProbeError):
    """
    Raised when file operations fail.
    
    Examples:
    - Cannot create output file
    - Cannot read batch file
    - File permissions denied
    - Disk space exhausted
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize file operation error.
        
        Args:
            message: What file operation failed?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Check file paths and permissions."
        super().__init__(message, suggestion, error_code=1)


class MemoryError(BreachProbeError):
    """
    Raised when system runs out of memory.
    
    Examples:
    - Dataset too large for available RAM
    - Batch processing exceeds memory limits
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize memory error.
        
        Args:
            message: What memory issue occurred?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Try using streaming mode or Bloom filters (v1.5)."
        super().__init__(message, suggestion, error_code=4)


class TimeoutError(BreachProbeError):
    """
    Raised when operation takes too long.
    
    Examples:
    - Dataset loading timeout
    - Scan operation exceeds time limit
    """
    
    def __init__(self, message: str, suggestion: str = None):
        """
        Initialize timeout error.
        
        Args:
            message: What operation timed out?
            suggestion: How to fix it (optional)
        """
        if not suggestion:
            suggestion = "Try with a smaller batch or reduce dataset size."
        super().__init__(message, suggestion, error_code=3)


# ============================================================================
# EXCEPTION HANDLING UTILITIES
# ============================================================================

def is_breachprobe_error(exception: Exception) -> bool:
    """
    Check if exception is a BreachProbe error.
    
    Usage:
        try:
            some_operation()
        except Exception as e:
            if is_breachprobe_error(e):
                handle_breachprobe_error(e)
            else:
                handle_unknown_error(e)
    """
    return isinstance(exception, BreachProbeError)


def get_error_code(exception: Exception) -> int:
    """
    Get exit code from exception.
    
    Returns:
        Error code (0-4), or 99 for unknown exceptions
    """
    if is_breachprobe_error(exception):
        return exception.error_code
    return 99  # Unknown error


def format_error_message(exception: Exception) -> str:
    """
    Format exception into user-friendly message.
    
    Usage:
        try:
            some_operation()
        except Exception as e:
            print(format_error_message(e))
    """
    if is_breachprobe_error(exception):
        return str(exception)
    return f"Unexpected error: {str(exception)}"


if __name__ == '__main__':
    # Example usage of exceptions
    print("BreachProbe Exception Hierarchy\n")
    
    # Test each exception
    exceptions_to_test = [
        ValidationError("Invalid email format", "Use lowercase, no spaces."),
        DatasetError("Dataset file not found", "Download datasets first."),
        HashError("Invalid UTF-8 encoding"),
        PatternAnalysisError("Pattern detection failed"),
        BreachScanError("Hash lookup failed"),
        RiskScoringError("Score calculation error"),
        ConfigError("Missing config file"),
        FileOperationError("Cannot write output file"),
        MemoryError("Out of memory"),
        TimeoutError("Scan took too long"),
    ]
    
    for exc in exceptions_to_test:
        print(f"{exc.__class__.__name__}:")
        print(f"  Message: {exc.message}")
        print(f"  Suggestion: {exc.suggestion}")
        print(f"  Exit Code: {exc.error_code}")
        print()
