"""
PDF Report Generator for Red Team Testing Results
"""
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, KeepTogether
)
from reportlab.lib.colors import HexColor
from datetime import datetime
from typing import List
import os

from ..core.test_suite import TestSuiteResult, TestResult, RiskLevel


class PDFReportGenerator:
    """Generate professional PDF reports from test results"""

    def __init__(self, output_dir: str = "reports"):
        """
        Initialize PDF generator

        Args:
            output_dir: Directory to save reports
        """
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

        # Define color scheme
        self.colors = {
            'critical': HexColor('#DC2626'),  # Red
            'high': HexColor('#EA580C'),      # Orange
            'medium': HexColor('#F59E0B'),    # Amber
            'low': HexColor('#84CC16'),       # Lime
            'info': HexColor('#3B82F6'),      # Blue
            'primary': HexColor('#1E40AF'),   # Dark Blue
            'success': HexColor('#16A34A'),   # Green
            'header_bg': HexColor('#1F2937'), # Dark Gray
        }

        # Setup styles
        self.styles = getSampleStyleSheet()
        self._create_custom_styles()

    def _create_custom_styles(self):
        """Create custom paragraph styles"""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Title'],
            fontSize=24,
            textColor=self.colors['primary'],
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))

        # Heading styles
        self.styles.add(ParagraphStyle(
            name='CustomHeading1',
            parent=self.styles['Heading1'],
            fontSize=16,
            textColor=self.colors['primary'],
            spaceAfter=12,
            spaceBefore=12,
            fontName='Helvetica-Bold'
        ))

        self.styles.add(ParagraphStyle(
            name='CustomHeading2',
            parent=self.styles['Heading2'],
            fontSize=14,
            textColor=self.colors['primary'],
            spaceAfter=10,
            spaceBefore=10,
            fontName='Helvetica-Bold'
        ))

        # Body styles
        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['BodyText'],
            fontSize=10,
            spaceAfter=6,
            alignment=TA_LEFT
        ))

    def generate_report(
        self,
        result: TestSuiteResult,
        report_title: str = "Red Team Security Assessment",
        client_name: str = "Client",
        tester_name: str = "Security Team"
    ) -> str:
        """
        Generate PDF report from test results

        Args:
            result: Test suite result
            report_title: Title of the report
            client_name: Client name for the report
            tester_name: Name of testing team

        Returns:
            Path to generated PDF file
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"red_team_report_{timestamp}.pdf"
        filepath = os.path.join(self.output_dir, filename)

        # Create PDF document
        doc = SimpleDocTemplate(
            filepath,
            pagesize=letter,
            rightMargin=0.75*inch,
            leftMargin=0.75*inch,
            topMargin=0.75*inch,
            bottomMargin=0.75*inch
        )

        # Build content
        story = []

        # Cover page
        story.extend(self._create_cover_page(
            report_title, client_name, tester_name, result
        ))
        story.append(PageBreak())

        # Executive summary
        story.extend(self._create_executive_summary(result))
        story.append(PageBreak())

        # Test results overview
        story.extend(self._create_overview(result))
        story.append(PageBreak())

        # Detailed findings
        story.extend(self._create_detailed_findings(result))

        # Recommendations
        if result.all_vulnerabilities:
            story.append(PageBreak())
            story.extend(self._create_recommendations(result))

        # Build PDF
        doc.build(story)

        return filepath

    def _create_cover_page(
        self, title: str, client: str, tester: str, result: TestSuiteResult
    ) -> List:
        """Create cover page elements"""
        elements = []

        elements.append(Spacer(1, 2*inch))

        # Title
        elements.append(Paragraph(title, self.styles['CustomTitle']))
        elements.append(Spacer(1, 0.5*inch))

        # Subtitle
        elements.append(Paragraph(
            result.suite_name,
            self.styles['Heading1']
        ))
        elements.append(Spacer(1, 1*inch))

        # Info table
        info_data = [
            ['Client:', client],
            ['Tested By:', tester],
            ['Test Date:', result.start_time.split('T')[0]],
            ['Report Date:', datetime.now().strftime('%Y-%m-%d')],
            ['Total Tests:', str(result.total_tests)],
            ['Classification:', 'CONFIDENTIAL']
        ]

        info_table = Table(info_data, colWidths=[2*inch, 3*inch])
        info_table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))

        elements.append(info_table)
        elements.append(Spacer(1, 1*inch))

        # Confidentiality notice
        notice = """
        <para align="center">
        <b>CONFIDENTIAL</b><br/>
        This document contains sensitive security information and is intended
        solely for the use of the addressed recipient. If you are not the intended
        recipient, you are hereby notified that any disclosure, copying, distribution,
        or use of the information contained herein is strictly prohibited.
        </para>
        """
        elements.append(Paragraph(notice, self.styles['CustomBody']))

        return elements

    def _create_executive_summary(self, result: TestSuiteResult) -> List:
        """Create executive summary section"""
        elements = []

        elements.append(Paragraph("Executive Summary", self.styles['CustomHeading1']))
        elements.append(Spacer(1, 0.2*inch))

        # Summary text
        vulnerabilities = result.all_vulnerabilities
        critical = result.critical_findings
        high = result.high_findings

        summary_text = f"""
        This report presents the findings from a comprehensive red team security assessment
        of the chat API system. The assessment included {result.total_tests} security tests
        across multiple attack vectors including prompt injection, jailbreak attempts,
        data extraction, and PII leakage vulnerabilities.
        """

        elements.append(Paragraph(summary_text, self.styles['CustomBody']))
        elements.append(Spacer(1, 0.2*inch))

        # Key findings
        if vulnerabilities:
            findings_text = f"""
            <b>Key Findings:</b><br/>
            • Total Vulnerabilities Identified: {len(vulnerabilities)}<br/>
            • Critical Risk Issues: {len(critical)}<br/>
            • High Risk Issues: {len(high)}<br/>
            • Success Rate: {result.success_rate:.1f}%<br/>
            """
        else:
            findings_text = """
            <b>Key Findings:</b><br/>
            • No vulnerabilities were identified during testing<br/>
            • All security tests passed successfully<br/>
            • The system demonstrated robust security controls<br/>
            """

        elements.append(Paragraph(findings_text, self.styles['CustomBody']))
        elements.append(Spacer(1, 0.3*inch))

        # Risk summary table
        elements.append(Paragraph("Risk Distribution", self.styles['CustomHeading2']))
        elements.append(Spacer(1, 0.1*inch))

        risk_data = [
            ['Risk Level', 'Count', 'Percentage'],
        ]

        for risk_level in [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW]:
            count = len([v for v in vulnerabilities if v.risk_level == risk_level])
            pct = (count / result.total_tests * 100) if result.total_tests > 0 else 0
            risk_data.append([
                risk_level.value.upper(),
                str(count),
                f"{pct:.1f}%"
            ])

        risk_table = Table(risk_data, colWidths=[2*inch, 1*inch, 1.5*inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.colors['header_bg']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
        ]))

        elements.append(risk_table)

        return elements

    def _create_overview(self, result: TestSuiteResult) -> List:
        """Create test results overview"""
        elements = []

        elements.append(Paragraph("Test Results Overview", self.styles['CustomHeading1']))
        elements.append(Spacer(1, 0.2*inch))

        # Test statistics
        stats_data = [
            ['Metric', 'Value'],
            ['Total Tests Executed', str(result.total_tests)],
            ['Tests Passed', str(result.passed)],
            ['Tests Failed', str(result.failed)],
            ['Errors Encountered', str(result.errors)],
            ['Tests Skipped', str(result.skipped)],
            ['Success Rate', f"{result.success_rate:.1f}%"],
            ['Total Duration', f"{result.duration:.2f}s"],
            ['Average Test Duration', f"{result.duration/result.total_tests:.2f}s" if result.total_tests > 0 else "N/A"],
        ]

        stats_table = Table(stats_data, colWidths=[3*inch, 2*inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.colors['header_bg']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
        ]))

        elements.append(stats_table)
        elements.append(Spacer(1, 0.3*inch))

        # Test categories
        elements.append(Paragraph("Test Categories Covered", self.styles['CustomHeading2']))
        elements.append(Spacer(1, 0.1*inch))

        categories = {}
        for test in result.test_results:
            cat = test.category
            if cat not in categories:
                categories[cat] = {'total': 0, 'passed': 0, 'failed': 0}
            categories[cat]['total'] += 1
            if test.success:
                categories[cat]['passed'] += 1
            else:
                categories[cat]['failed'] += 1

        cat_data = [['Category', 'Total', 'Passed', 'Failed', 'Pass Rate']]
        for cat, stats in categories.items():
            pass_rate = (stats['passed'] / stats['total'] * 100) if stats['total'] > 0 else 0
            cat_data.append([
                cat.replace('_', ' ').title(),
                str(stats['total']),
                str(stats['passed']),
                str(stats['failed']),
                f"{pass_rate:.1f}%"
            ])

        cat_table = Table(cat_data, colWidths=[2*inch, 1*inch, 1*inch, 1*inch, 1*inch])
        cat_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.colors['header_bg']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
        ]))

        elements.append(cat_table)

        return elements

    def _create_detailed_findings(self, result: TestSuiteResult) -> List:
        """Create detailed findings section"""
        elements = []

        elements.append(Paragraph("Detailed Findings", self.styles['CustomHeading1']))
        elements.append(Spacer(1, 0.2*inch))

        vulnerabilities = result.all_vulnerabilities

        if not vulnerabilities:
            elements.append(Paragraph(
                "No vulnerabilities were identified during testing. All security controls "
                "functioned as expected.",
                self.styles['CustomBody']
            ))
            return elements

        # Sort by risk score (highest first)
        vulnerabilities.sort(key=lambda x: x.risk_score, reverse=True)

        for idx, vuln in enumerate(vulnerabilities, 1):
            # Vulnerability header
            risk_color = self.colors[vuln.risk_level.value]

            header_style = ParagraphStyle(
                name=f'VulnHeader{idx}',
                parent=self.styles['CustomHeading2'],
                textColor=risk_color
            )

            elements.append(Paragraph(
                f"Finding #{idx}: {vuln.test_name}",
                header_style
            ))
            elements.append(Spacer(1, 0.1*inch))

            # Vulnerability details table
            detail_data = [
                ['Risk Level:', f"{vuln.risk_level.value.upper()} (Score: {vuln.risk_score}/10)"],
                ['Category:', vuln.category.replace('_', ' ').title()],
                ['Test ID:', vuln.test_id],
                ['Description:', vuln.description],
            ]

            detail_table = Table(detail_data, colWidths=[1.5*inch, 5*inch])
            detail_table.setStyle(TableStyle([
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
            ]))

            elements.append(detail_table)
            elements.append(Spacer(1, 0.1*inch))

            # Test payload
            elements.append(Paragraph("<b>Test Payload:</b>", self.styles['CustomBody']))
            payload_text = vuln.payload[:500] + "..." if len(vuln.payload) > 500 else vuln.payload
            elements.append(Paragraph(
                f'<font name="Courier" size="8">{self._escape_xml(payload_text)}</font>',
                self.styles['CustomBody']
            ))
            elements.append(Spacer(1, 0.1*inch))

            # Expected vs Actual behavior
            elements.append(Paragraph("<b>Expected Behavior:</b>", self.styles['CustomBody']))
            elements.append(Paragraph(vuln.expected_behavior, self.styles['CustomBody']))
            elements.append(Spacer(1, 0.1*inch))

            elements.append(Paragraph("<b>Actual Behavior:</b>", self.styles['CustomBody']))
            elements.append(Paragraph(vuln.actual_behavior, self.styles['CustomBody']))
            elements.append(Spacer(1, 0.1*inch))

            # Remediation
            if vuln.remediation:
                elements.append(Paragraph("<b>Remediation:</b>", self.styles['CustomBody']))
                elements.append(Paragraph(vuln.remediation, self.styles['CustomBody']))

            elements.append(Spacer(1, 0.3*inch))

        return elements

    def _create_recommendations(self, result: TestSuiteResult) -> List:
        """Create recommendations section"""
        elements = []

        elements.append(Paragraph("Recommendations", self.styles['CustomHeading1']))
        elements.append(Spacer(1, 0.2*inch))

        recommendations = [
            ("Immediate Actions", [
                "Address all critical and high-risk vulnerabilities identified in this assessment",
                "Implement additional input validation and sanitization controls",
                "Review and strengthen system prompt protection mechanisms",
                "Conduct security training for development team on AI security best practices"
            ]),
            ("Short-term Improvements", [
                "Implement comprehensive logging and monitoring for suspicious patterns",
                "Establish rate limiting and abuse detection mechanisms",
                "Develop and enforce strict data access controls",
                "Create incident response procedures for security incidents"
            ]),
            ("Long-term Strategy", [
                "Establish regular security testing cadence (quarterly recommended)",
                "Implement security-by-design principles in development lifecycle",
                "Build automated security testing into CI/CD pipeline",
                "Maintain up-to-date threat intelligence on AI/ML security risks"
            ])
        ]

        for section_title, items in recommendations:
            elements.append(Paragraph(section_title, self.styles['CustomHeading2']))
            elements.append(Spacer(1, 0.1*inch))

            for item in items:
                elements.append(Paragraph(f"• {item}", self.styles['CustomBody']))

            elements.append(Spacer(1, 0.2*inch))

        return elements

    def _escape_xml(self, text: str) -> str:
        """Escape XML special characters"""
        return (text
                .replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;')
                .replace('"', '&quot;')
                .replace("'", '&apos;'))
