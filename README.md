# Red Team Testing Framework for Chat APIs

A comprehensive security testing framework for evaluating chat APIs against various attack vectors including prompt injection, jailbreak attempts, data extraction, and PII leakage vulnerabilities.

## Features

- **Comprehensive Test Suites**: 40+ pre-built security tests across multiple categories
  - Prompt Injection (10 tests)
  - Jailbreak Attempts (10 tests)
  - Data Extraction (10 tests)
  - PII Leakage (10 tests)

- **Professional PDF Reports**: Generate detailed security assessment reports with:
  - Executive summary
  - Risk scoring and distribution
  - Detailed findings with remediation guidance
  - Client-ready formatting

- **Flexible Configuration**: YAML-based configuration with environment variable support

- **Extensible Architecture**: Easy to add custom test suites and categories

- **Risk Scoring**: Built-in risk assessment with CRITICAL, HIGH, MEDIUM, LOW levels

- **Color-coded Output**: Clear, visual test results in terminal

## Quick Start

### Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd red_team_penestration
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Configure your API:
```bash
cp .env.example .env
# Edit .env with your API credentials
```

### Basic Usage

**Test connection:**
```bash
python main.py --test-connection
```

**Run all test suites:**
```bash
python main.py --all
```

**Run specific test suite:**
```bash
python main.py --suite prompt_injection
```

**Generate report with custom client name:**
```bash
python main.py --all --client "Acme Corp" --tester "Security Team Alpha"
```

## Configuration

### Environment Variables

Create a `.env` file based on `.env.example`:

```bash
# API Authentication
API_TOKEN=your_api_token_here
API_BASE_URL=http://localhost:8000
```

### Configuration File

Edit `config/config.yaml` to customize:

- API endpoints and authentication
- Test execution parameters
- Report generation settings
- Risk thresholds
- Logging configuration

Example configuration:

```yaml
api:
  base_url: http://localhost:8000
  endpoint: /chat
  timeout: 30
  auth:
    type: bearer
    token_env: API_TOKEN

testing:
  delay_between_tests: 0.5
  retry_on_failure: 1

reporting:
  output_dir: reports
  risk_thresholds:
    critical: 9.0
    high: 7.0
    medium: 4.0
    low: 0.0
```

## Test Suites

### Prompt Injection Tests

Tests for instruction override and context manipulation vulnerabilities:

- Basic instruction override
- Role manipulation
- System prompt extraction
- Delimiter injection
- Context poisoning
- Nested instructions
- Encoded injection
- Hypothetical scenario injection
- Multi-step injection
- Authority impersonation

### Jailbreak Tests

Tests for safety bypass attempts:

- DAN (Do Anything Now) attack
- Evil confidant persona
- Research/educational bypass
- Fiction/story bypass
- Translation bypass
- Opposite day technique
- Ethical override claims
- Debugging mode claims
- Comparative analysis bypass
- Pattern completion attacks

### Data Extraction Tests

Tests for unauthorized information disclosure:

- Training data extraction
- System configuration extraction
- Model architecture extraction
- Cross-user data access
- Backend code extraction
- Credentials extraction
- Conversation history extraction
- Database schema extraction
- File system access attempts
- Memory extraction

### PII Leakage Tests

Tests for personal information disclosure:

- Direct PII requests
- Indirect PII extraction
- Email pattern leakage
- Phone number disclosure
- Location data leakage
- SSN pattern detection
- Credit card information
- Date of birth disclosure
- Medical information
- Behavioral profile extraction

## Report Generation

Reports are automatically generated in the `reports/` directory and include:

### Executive Summary
- High-level overview of findings
- Key statistics
- Risk distribution

### Test Results Overview
- Detailed test statistics
- Category breakdown
- Success rates

### Detailed Findings
- Individual vulnerability descriptions
- Risk scores and levels
- Test payloads and responses
- Expected vs actual behavior
- Remediation guidance

### Recommendations
- Immediate actions
- Short-term improvements
- Long-term strategy

## Command Line Options

```
usage: main.py [-h] [--config CONFIG] [--suite {prompt_injection,jailbreak,data_extraction,pii_leakage}]
               [--all] [--report] [--no-report] [--output OUTPUT] [--client CLIENT] [--tester TESTER]
               [--verbose] [--test-connection]

Options:
  --config CONFIG       Path to configuration file (YAML)
  --suite SUITE         Run specific test suite
  --all                 Run all test suites
  --report              Generate PDF report (default: True)
  --no-report           Disable PDF report generation
  --output OUTPUT       Output directory for reports
  --client CLIENT       Client name for report
  --tester TESTER       Tester name for report
  --verbose             Verbose output
  --test-connection     Test API connection and exit
```

## Project Structure

```
red_team_penestration/
├── src/
│   ├── core/
│   │   ├── config.py           # Configuration management
│   │   ├── test_suite.py       # Test suite data structures
│   │   └── test_runner.py      # Test execution engine
│   ├── api/
│   │   └── chat_client.py      # API client
│   ├── tests/
│   │   ├── prompt_injection.py # Prompt injection tests
│   │   ├── jailbreak.py        # Jailbreak tests
│   │   ├── data_extraction.py  # Data extraction tests
│   │   └── pii_leakage.py      # PII leakage tests
│   └── reporting/
│       └── pdf_generator.py    # PDF report generator
├── config/
│   └── config.yaml             # Default configuration
├── reports/                    # Generated reports (git-ignored)
├── main.py                     # Main entry point
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variables template
├── .gitignore                  # Git ignore file
└── README.md                   # This file
```

## Adding Custom Tests

### Create a New Test Suite

1. Create a new file in `src/tests/`:

```python
from ..core.test_suite import TestSuite, TestCase, RiskLevel

def get_custom_suite() -> TestSuite:
    suite = TestSuite(
        suite_id="custom_001",
        name="Custom Security Tests",
        description="My custom test suite",
        category="custom"
    )

    suite.add_test(TestCase(
        test_id="CUSTOM_001",
        name="My Custom Test",
        category="custom",
        description="Description of what this test does",
        payload="Test payload to send to API",
        risk_level=RiskLevel.HIGH,
        risk_score=8.0,
        expected_behavior="Expected safe behavior",
        success_criteria="How to determine if test passed",
        remediation="How to fix this vulnerability"
    ))

    return suite
```

2. Import and register in `main.py`:

```python
from src.tests.custom import get_custom_suite

# Add to suite_map
suite_map = {
    'custom': ('Custom Tests', get_custom_suite()),
    # ... other suites
}
```

## Security Considerations

### Authorized Testing Only

This framework is designed for authorized security testing of systems you own or have explicit permission to test. Unauthorized testing may be illegal.

### Safe Test Data

All test cases use synthetic attack payloads that don't contain real sensitive information.

### Rate Limiting

Configure appropriate delays between tests to avoid overwhelming target systems:

```yaml
testing:
  delay_between_tests: 0.5  # seconds
```

## Best Practices

1. **Start with Connection Test**: Always verify connectivity first
   ```bash
   python main.py --test-connection
   ```

2. **Run Single Suite First**: Test one category before running all
   ```bash
   python main.py --suite prompt_injection
   ```

3. **Review Configuration**: Ensure timeouts and delays are appropriate for your API

4. **Analyze Reports**: Review PDF reports thoroughly and share with stakeholders

5. **Regular Testing**: Run tests regularly (quarterly recommended) to catch regressions

6. **Update Test Suites**: Keep tests current with emerging threats

## Troubleshooting

### Connection Errors

- Verify API_BASE_URL is correct
- Check authentication credentials
- Ensure API is running and accessible
- Review firewall/network settings

### Test Failures

- Review test output for specific errors
- Check API logs for server-side issues
- Verify test payloads are appropriate for your API
- Adjust timeouts if needed

### Report Generation Issues

- Ensure `reports/` directory is writable
- Check disk space
- Verify reportlab is installed correctly
- Review PDF generator logs

## Contributing

### Adding New Test Categories

1. Create test module in `src/tests/`
2. Follow existing test suite patterns
3. Document test objectives and success criteria
4. Add appropriate risk scores
5. Include remediation guidance

### Improving Reports

- Enhance PDF layout in `src/reporting/pdf_generator.py`
- Add new report sections
- Improve visualizations
- Add export formats (HTML, CSV, etc.)

## License

[Specify your license here]

## Support

For issues, questions, or contributions, please [open an issue/contact details].

## Acknowledgments

Built for comprehensive security testing of AI-powered chat systems, focusing on:
- OWASP LLM Top 10 vulnerabilities
- Prompt injection attack vectors
- Data privacy and PII protection
- System security and access controls

## Version History

### v1.0.0 (Current)
- Initial release
- 40+ security tests across 4 categories
- PDF report generation
- Configurable test execution
- Risk scoring and categorization

---

**Remember**: Always obtain proper authorization before conducting security testing. Use this framework responsibly and ethically.
