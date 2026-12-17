
# SecurePass – Password Strength Checker

SecurePass is a Python-based password security tool designed to evaluate password strength and provide security recommendations.

## Features

- Password strength analysis
- Password entropy calculation
- Common password pattern detection
- Password security recommendations
- Secure password generation
- Command-line interface (CLI)
- Automated testing using Pytest

## Project Structure

```text
SecurePass_Source/
├── cli.py
├── config.py
├── core/
│   ├── analyzer.py
│   ├── entropy.py
│   ├── password_generator.py
│   ├── pattern_detector.py
│   └── recommendation.py
├── tests/
│   ├── test_analyzer.py
│   ├── test_generator.py
│   └── test_recommendation.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_GITHUB_USERNAME/SecurePass-Password-Strength-Checker.git
```

Navigate into the project:

```bash
cd SecurePass-Password-Strength-Checker
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the application:

```bash
python cli.py
```

## Testing

Run automated tests:

```bash
pytest
```

## Technologies Used

- Python
- Pytest
- Python Security Libraries

## Author

Raj Pathak

## Disclaimer

This project is developed for educational purposes and password security awareness.
