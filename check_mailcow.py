#!/usr/bin/env python3
"""
Mailcow monitoring check command for multiple monitoring systems (e.g. Icinga2, Nagios).
"""

import sys
import argparse
from enum import Enum
from typing import Dict, Optional

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
except ImportError as e:
    print(f"Missing Python module: {e.name}")
    sys.exit(255)

TIMEOUT = 10


class CheckState(Enum):
    """Monitoring check states (compatible with Nagios/Icinga return codes)."""

    OK = 0
    WARNING = 1
    CRITICAL = 2
    UNKNOWN = 3


class MailcowCheck:
    """Performs various monitoring checks against the Mailcow API."""

    API_URL = "https://{host}:{port}/api/v1/{uri}"

    def __init__(self):
        """Initialize state and parse command line arguments."""
        self.options = {}
        self.perfdata = []
        self.check_result = CheckState.UNKNOWN
        self.check_message = ""

        self.parse_arguments()

        if self.options.api_insecure:
            # Disable urllib3 warning about insecure requests
            requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)

    def parse_arguments(self):
        """Parse command-line arguments for API connection and check settings."""
        parser = argparse.ArgumentParser(
            description="Check command for Mailcow dockerized monitoring."
        )

        api_opts = parser.add_argument_group("API Options")
        api_opts.add_argument(
            "-H", "--host", required=True, help="Mailcow API Hostname or IP address"
        )
        api_opts.add_argument("--api-token", required=True, help="API Token")
        api_opts.add_argument("-p", "--port", required=True, help="API Port")
        api_opts.add_argument(
            "-k",
            "--insecure",
            dest="api_insecure",
            action="store_true",
            default=False,
            help="Disable HTTPS certificate verification",
        )

        check_opts = parser.add_argument_group("Check Options")
        check_opts.add_argument(
            "-m",
            "--mode",
            required=True,
            choices=[
                "mailqueue",
                "quarantine",
                "containerstatus",
                "diskstatus",
                "version",
                "mailboxquota",
                "domainstatus",
                "spamscore",
                "compliance",
            ],
            help="Monitoring check mode.",
        )
        check_opts.add_argument(
            "-v",
            "--verbose",
            action="count",
            default=0,
            help="Enable verbose output (-v/-vv/-vvv)",
        )
        check_opts.add_argument(
            "-w",
            "--warning",
            dest="threshold_warning",
            type=float,
            help="Warning threshold value",
        )
        check_opts.add_argument(
            "-c",
            "--critical",
            dest="threshold_critical",
            type=float,
            help="Critical threshold value",
        )
        check_opts.add_argument(
            "-d", "--domain", help="Domain string (required for 'mailboxquota' mode)"
        )

        self.options = parser.parse_args()

    def build_url(self, uri: str) -> str:
        """Construct a Mailcow API URL for the given endpoint URI."""
        return self.API_URL.format(
            host=self.options.host, port=self.options.port, uri=uri
        )

    def request(self, endpoint: str) -> Optional[Dict]:
        """
        Execute a GET request against the Mailcow API and return parsed JSON.

        Exits with UNKNOWN state on connection or HTTP errors.
        """
        try:
            response = requests.get(
                self.build_url(endpoint),
                headers={
                    "accept": "application/json",
                    "X-API-KEY": self.options.api_token,
                },
                verify=not self.options.api_insecure,
                timeout=TIMEOUT,
            )
            response.raise_for_status()
            return response.json()
        except requests.exceptions.ConnectTimeout:
            self.exit(CheckState.UNKNOWN, "Connection to Mailcow timed out.")
        except requests.exceptions.SSLError:
            self.exit(CheckState.UNKNOWN, "Certificate validation failed.")
        except requests.exceptions.ConnectionError:
            self.exit(CheckState.UNKNOWN, "Failed to resolve hostname.")
        except requests.exceptions.HTTPError as e:
            code = e.response.status_code
            if code == 401:
                msg = "Invalid username or password."
            elif code == 403:
                msg = "Access denied: insufficient permissions."
            else:
                msg = f"HTTP error {code}."
            self.exit(CheckState.UNKNOWN, f"API request failed: {msg}")

    def exit(self, state: CheckState, message: str):
        """Print monitoring output and exit with the corresponding state code."""
        print(f"[{state.name}] {message}")
        sys.exit(state.value)

    def add_perfdata(
        self, label: str, value, warn=None, crit=None, minv=None, maxv=None
    ):
        """Append a performance data metric in Nagios format."""
        perf_line = f"{label}={value}"
        if warn is not None:
            perf_line += f";{warn}"
        if crit is not None:
            perf_line += f";{crit}"
        if minv is not None:
            perf_line += f";{minv}"
        if maxv is not None:
            perf_line += f";{maxv}"
        self.perfdata.append(perf_line)

    def final_output(self):
        """Print final monitoring message and performance data, then exit."""
        message = self.check_message
        if self.perfdata:
            message += " | " + " ".join(self.perfdata)
        self.exit(self.check_result, message)

    def set_state_by_threshold(self, value: float):
        """Set the check result state based on warning and critical thresholds."""
        if (
            self.options.threshold_critical is not None
            and value >= self.options.threshold_critical
        ):
            self.check_result = CheckState.CRITICAL
        elif (
            self.options.threshold_warning is not None
            and value >= self.options.threshold_warning
        ):
            self.check_result = CheckState.WARNING
        else:
            self.check_result = CheckState.OK

    # -------------------------
    # Checks
    # -------------------------

    def check_mailqueue(self):
        """Check the number of messages in the Mailcow mail queue."""
        data = self.request("get/mailq/all")
        count = len(data)
        self.check_message = f"{count} messages in mail queue."
        self.set_state_by_threshold(count)
        self.add_perfdata(
            "mailqueue",
            count,
            self.options.threshold_warning,
            self.options.threshold_critical,
            0,
        )

    def check_quarantine(self):
        """Check the number of messages in the Mailcow quarantine."""
        data = self.request("get/quarantine/all")
        count = len(data)
        self.check_message = f"{count} messages in quarantine."
        self.set_state_by_threshold(count)
        self.add_perfdata(
            "quarantine",
            count,
            self.options.threshold_warning,
            self.options.threshold_critical,
            0,
        )

    def check_containerstatus(self):
        """Check the running status of all Mailcow Docker containers."""
        data = self.request("get/status/containers")
        total = len(data)
        critical_count = 0

        output_helper = []

        for name, container in data.items():
            state = container.get("state")
            if state != "running":
                critical_count += 1
                output_helper.append(f"[CRITICAL] {name} is {state}.")
            else:
                output_helper.append(f"[OK] {name} is {state}.")

        if critical_count > 0:
            self.check_result = CheckState.CRITICAL
            self.check_message = f"{critical_count}/{total} containers not running.\n"
            self.check_message += "\n".join(output_helper)
        else:
            self.check_result = CheckState.OK
            self.check_message = f"All {total} containers running.\n"
            if self.options.verbose:
                self.check_message += "\n".join(output_helper)

    def check_diskstatus(self):
        """Check the disk usage of the Mailcow vmail volume."""
        data = self.request("get/status/vmail")
        disk = data.get("disk")
        used_pct = float(data.get("used_percent").strip("%"))
        self.check_message = f"Disk {disk} usage: {used_pct}%."
        self.set_state_by_threshold(used_pct)
        self.add_perfdata(
            disk,
            used_pct,
            self.options.threshold_warning,
            self.options.threshold_critical,
            0,
            100,
        )

    def check_version(self):
        """Retrieve and report the current Mailcow version."""
        version = self.request("get/status/version").get("version")
        try:
            newest_version_data = requests.get(
                "https://api.github.com/repos/mailcow/mailcow-dockerized/releases/latest"
            )
            newest_version_data.raise_for_status()
            newest_version_data = newest_version_data.json()
        except requests.exceptions.ConnectTimeout:
            self.exit(CheckState.UNKNOWN, "Connection to Github timed out.")
        except requests.exceptions.HTTPError:
            self.exit(CheckState.UNKNOWN, "Github API request failed")

        newest_version = newest_version_data.get("tag_name")

        if newest_version == version:
            self.check_message = f"Mailcow version {version} is up to date.\n"
            self.check_result = CheckState.OK
        else:
            self.check_message = "Mailcow update available\n"
            self.check_result = CheckState.WARNING
        if self.options.verbose:
            self.check_message += f"Github Version:    {newest_version}\n"
            self.check_message += f"Installed version: {newest_version}\n"

    def check_mailboxquota(self):
        """Check mailbox quota usage for all active mailboxes in a domain."""
        if not self.options.domain:
            self.exit(CheckState.UNKNOWN, "Domain required for mailboxquota check.")
        domain_data = self.request(f"get/domain/{self.options.domain}")

        if domain_data.get("active_int") == 1:
            data = self.request(f"get/mailbox/all/{self.options.domain}")

            critical_count = 0
            warning_count = 0

            output_helper = []

            for m in data:
                if m.get("active_int") != 1:
                    continue
                try:
                    usage = float(m.get("percent_in_use") or 0)
                except ValueError:
                    usage = 0.0
                name = m.get("username")
                self.add_perfdata(
                    name,
                    f"{usage}%",
                    self.options.threshold_warning,
                    self.options.threshold_critical,
                    0,
                    100,
                )

                if usage >= self.options.threshold_critical:
                    critical_count += 1
                    output_helper.append(f"[CRITICAL] mailbox {name} is {usage}% full")
                elif usage >= self.options.threshold_warning:
                    warning_count += 1
                    output_helper.append(f"[WARNING] mailbox {name} is {usage}% full")
                else:
                    output_helper.append(f"[OK] mailbox {name} is {usage}% full")

            if critical_count > 0:
                self.check_result = CheckState.CRITICAL
                self.check_message = f"{critical_count} mailboxes of '{self.options.domain}' in critical state.\n"
                self.check_message += "\n".join(output_helper)
            elif warning_count > 0:
                self.check_result = CheckState.WARNING
                self.check_message = f"{warning_count} mailboxes of '{self.options.domain}' in warning state.\n"
                self.check_message += "\n".join(output_helper)
            else:
                self.check_result = CheckState.OK
                self.check_message = (
                    f"All mailbox quotas of '{self.options.domain}' are OK.\n"
                )
                if self.options.verbose:
                    self.check_message += "\n".join(output_helper)
        else:
            self.check_result = CheckState.OK
            self.check_message = f"Domain '{self.options.domain}' is not active"

    def check_domainstatus(self):
        """Check status of domain"""
        if not self.options.domain:
            self.exit(CheckState.UNKNOWN, "Domain required for mailboxquota check.")
        domain_data = self.request(f"get/domain/{self.options.domain}")

        active = domain_data.get("active_int")
        mboxes = domain_data.get("max_num_mboxes_for_domain")
        mboxes_left = domain_data.get("mboxes_left")

        output_helper = []
        warning_count = 0
        critical_count = 0
        if active == 1:
            if mboxes_left == 0:
                output_helper.append(
                    f"[CRITICAL] {mboxes_left}/{mboxes} free mailboxes are available."
                )
                critical_count += 1
            else:
                output_helper.append(
                    f"[OK] {mboxes_left}/{mboxes} free mailboxes are available."
                )

            if critical_count > 0:
                self.check_result = CheckState.CRITICAL
                self.check_message = (
                    f"Domain '{self.options.domain}' in critical state.\n"
                )
                self.check_message += "\n".join(output_helper)
            elif warning_count > 0:
                self.check_result = CheckState.WARNING
                self.check_message = (
                    f"Domain '{self.options.domain}' in warning state.\n"
                )
                self.check_message += "\n".join(output_helper)
            else:
                self.check_result = CheckState.OK
                self.check_message = f"Domain '{self.options.domain}' is ok.\n"
                if self.options.verbose:
                    self.check_message += "\n".join(output_helper)
        else:
            self.check_result = CheckState.OK
            self.check_message = f"Domain '{self.options.domain}' is not active"

    def check_spamscore(self):
        """Check spamscore of single mailboxes"""
        if not self.options.domain:
            self.exit(CheckState.UNKNOWN, "Domain required for mailboxquota check.")

        output_helper = []
        warning_count = 0
        critical_count = 0

        if "@" in self.options.domain:
            mailbox = self.request(f"get/spam-score/{self.options.domain}")

            score = mailbox.get("score")

            score = float(score.replace(",", "."))

            if score >= self.options.threshold_critical:
                output_helper.append(
                    f"[CRITICAL] spam-score of '{self.options.domain}' is {score}"
                )
                critical_count += 1
            elif score >= self.options.threshold_warning:
                output_helper.append(
                    f"[WARNING] spam-score of '{self.options.domain}' is {score}"
                )
                warning_count += 1
            else:
                output_helper.append(
                    f"[OK] spam-score of '{self.options.domain}' is {score}"
                )
        else:
            data = self.request(f"get/mailbox/all/{self.options.domain}")

            for mailbox in data:
                username = mailbox.get("username")

                data = self.request(f"get/spam-score/{username}")

                score = data.get("score")

                score = float(score.replace(",", "."))

                if score >= self.options.threshold_critical:
                    output_helper.append(
                        f"[CRITICAL] spam-score of '{username}' is {score}"
                    )
                    critical_count += 1
                elif score >= self.options.threshold_warning:
                    output_helper.append(
                        f"[WARNING] spam-score of '{username}' is {score}"
                    )
                    warning_count += 1
                else:
                    output_helper.append(f"[OK] spam-score of '{username}' is {score}")

        if critical_count > 0:
            self.check_result = CheckState.CRITICAL
            self.check_message = f"{critical_count} Spam-scores are in critical state\n"
            self.check_message += "\n".join(output_helper)
        elif warning_count < 0:
            self.check_result = CheckState.WARNING
            self.check_message = f"{warning_count} Spam-scores are in warning state\n"
            self.check_message += "\n".join(output_helper)
        else:
            self.check_result = CheckState.OK
            self.check_message = "Spam-scores are ok\n"
            if self.options.verbose:
                self.check_message += "\n".join(output_helper)

    def run(self):
        """Run the check based on the selected mode."""
        mode_func = getattr(self, f"check_{self.options.mode}", None)
        if not mode_func:
            self.exit(CheckState.UNKNOWN, f"Unsupported mode: {self.options.mode}")
        mode_func()
        self.final_output()


if __name__ == "__main__":
    MailcowCheck().run()
