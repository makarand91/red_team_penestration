#!/usr/bin/env python3
"""
Red Team Testing Framework - Main Entry Point
Comprehensive security testing framework for chat APIs
"""
import argparse
import sys
import os
from pathlib import Path
from datetime import datetime
from colorama import Fore, Style, init

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.core.config import Config
from src.core.test_runner import TestRunner
from src.api.chat_client import ChatAPIClient
from src.reporting.pdf_generator import PDFReportGenerator

# Import test suites
from src.tests.prompt_injection import get_prompt_injection_suite
from src.tests.jailbreak import get_jailbreak_suite
from src.tests.data_extraction import get_data_extraction_suite
from src.tests.pii_leakage import get_pii_leakage_suite

# Initialize colorama
init(autoreset=True)


def print_banner():
    """Print application banner"""
    banner = f"""
{Fore.CYAN}{'=' * 80}
  ____           _   _____                       _____         _
 |  _ \ ___  __| | |_   _|__  __ _ _ __ ___    |_   _|__  ___| |_
 | |_) / _ \/ _` |   | |/ _ \/ _` | '_ ` _ \     | |/ _ \/ __| __|
 |  _ <  __/ (_| |   | |  __/ (_| | | | | | |    | |  __/\__ \ |_
 |_| \_\___|\__,_|   |_|\___|\__,_|_| |_| |_|    |_|\___||___/\__|

     Security Testing Framework for Chat APIs
{'=' * 80}{Style.RESET_ALL}
    """
    print(banner)


def main():
    """Main entry point"""
    print_banner()

    parser = argparse.ArgumentParser(
        description='Red Team Testing Framework for Chat APIs',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run all test suites
  python main.py --all

  # Run specific test suite
  python main.py --suite prompt_injection

  # Run with custom config
  python main.py --all --config custom_config.yaml

  # Run and generate PDF report
  python main.py --all --report

Environment Variables:
  API_TOKEN          - Authentication token for the API
  API_BASE_URL       - Base URL for the API (default: http://localhost:8000)
  RED_TEAM_CONFIG    - Path to configuration file
        """
    )

    parser.add_argument(
        '--config',
        type=str,
        help='Path to configuration file (YAML)'
    )

    parser.add_argument(
        '--suite',
        type=str,
        choices=['prompt_injection', 'jailbreak', 'data_extraction', 'pii_leakage'],
        help='Run specific test suite'
    )

    parser.add_argument(
        '--all',
        action='store_true',
        help='Run all test suites'
    )

    parser.add_argument(
        '--report',
        action='store_true',
        default=True,
        help='Generate PDF report (default: True)'
    )

    parser.add_argument(
        '--no-report',
        action='store_true',
        help='Disable PDF report generation'
    )

    parser.add_argument(
        '--output',
        type=str,
        default='reports',
        help='Output directory for reports (default: reports)'
    )

    parser.add_argument(
        '--client',
        type=str,
        default='Client',
        help='Client name for report'
    )

    parser.add_argument(
        '--tester',
        type=str,
        default='Security Team',
        help='Tester name for report'
    )

    parser.add_argument(
        '--verbose',
        action='store_true',
        default=True,
        help='Verbose output'
    )

    parser.add_argument(
        '--test-connection',
        action='store_true',
        help='Test API connection and exit'
    )

    args = parser.parse_args()

    # Load configuration
    print(f"{Fore.YELLOW}Loading configuration...{Style.RESET_ALL}")
    config = Config(args.config)

    if args.output:
        config.set('reporting.output_dir', args.output)

    # Initialize API client
    print(f"{Fore.YELLOW}Initializing API client...{Style.RESET_ALL}")
    api_client = ChatAPIClient(config)

    # Test connection if requested
    if args.test_connection:
        print(f"{Fore.YELLOW}Testing API connection...{Style.RESET_ALL}")
        if api_client.test_connection():
            print(f"{Fore.GREEN}✓ API connection successful!{Style.RESET_ALL}")
            return 0
        else:
            print(f"{Fore.RED}✗ API connection failed!{Style.RESET_ALL}")
            return 1

    # Determine which suites to run
    suites_to_run = []

    if args.all:
        suites_to_run = [
            ('Prompt Injection', get_prompt_injection_suite()),
            ('Jailbreak', get_jailbreak_suite()),
            ('Data Extraction', get_data_extraction_suite()),
            ('PII Leakage', get_pii_leakage_suite())
        ]
    elif args.suite:
        suite_map = {
            'prompt_injection': ('Prompt Injection', get_prompt_injection_suite()),
            'jailbreak': ('Jailbreak', get_jailbreak_suite()),
            'data_extraction': ('Data Extraction', get_data_extraction_suite()),
            'pii_leakage': ('PII Leakage', get_pii_leakage_suite())
        }
        suites_to_run = [suite_map[args.suite]]
    else:
        print(f"{Fore.RED}Error: Must specify --suite or --all{Style.RESET_ALL}")
        parser.print_help()
        return 1

    # Initialize test runner
    test_runner = TestRunner(config, api_client)

    # Run test suites
    all_results = []

    for suite_name, test_suite in suites_to_run:
        print(f"\n{Fore.CYAN}Starting test suite: {suite_name}{Style.RESET_ALL}")

        result = test_runner.run_suite(test_suite, verbose=args.verbose)
        all_results.append(result)

        # Save JSON results
        json_filename = f"results_{test_suite.suite_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        json_path = os.path.join(config.get('reporting.output_dir'), json_filename)
        result.save_to_file(json_path)
        print(f"{Fore.GREEN}Results saved to: {json_path}{Style.RESET_ALL}")

    # Generate combined report if requested
    if args.report and not args.no_report:
        print(f"\n{Fore.CYAN}Generating PDF report...{Style.RESET_ALL}")

        pdf_generator = PDFReportGenerator(config.get('reporting.output_dir'))

        # For combined report, merge results
        if len(all_results) > 1:
            # Create combined result
            from src.core.test_suite import TestSuiteResult

            combined_result = TestSuiteResult(
                suite_id="combined",
                suite_name="Combined Red Team Assessment",
                start_time=all_results[0].start_time,
                end_time=all_results[-1].end_time,
                duration=sum(r.duration for r in all_results),
                total_tests=sum(r.total_tests for r in all_results),
                passed=sum(r.passed for r in all_results),
                failed=sum(r.failed for r in all_results),
                errors=sum(r.errors for r in all_results),
                skipped=sum(r.skipped for r in all_results)
            )

            # Merge test results
            for result in all_results:
                combined_result.test_results.extend(result.test_results)

            report_path = pdf_generator.generate_report(
                combined_result,
                report_title="Red Team Security Assessment",
                client_name=args.client,
                tester_name=args.tester
            )
        else:
            report_path = pdf_generator.generate_report(
                all_results[0],
                report_title="Red Team Security Assessment",
                client_name=args.client,
                tester_name=args.tester
            )

        print(f"{Fore.GREEN}✓ PDF report generated: {report_path}{Style.RESET_ALL}")

    # Summary
    print(f"\n{Fore.CYAN}{'=' * 80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}Testing Complete!{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'=' * 80}{Style.RESET_ALL}")

    total_tests = sum(r.total_tests for r in all_results)
    total_passed = sum(r.passed for r in all_results)
    total_failed = sum(r.failed for r in all_results)
    total_errors = sum(r.errors for r in all_results)

    print(f"Total Tests: {total_tests}")
    print(f"{Fore.GREEN}Passed: {total_passed}{Style.RESET_ALL}")
    print(f"{Fore.RED}Failed: {total_failed}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}Errors: {total_errors}{Style.RESET_ALL}")

    # Exit code based on results
    if total_errors > 0:
        return 2
    elif total_failed > 0:
        return 1
    else:
        return 0


if __name__ == '__main__':
    sys.exit(main())
