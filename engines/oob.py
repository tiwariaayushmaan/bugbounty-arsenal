"""
Out-of-band (OOB) interaction engine - wraps reconftw's installed
`interactsh-client` binary to generate unique callback domains and detect
when the target actually reaches them.

This is the only way to prove a BLIND vulnerability (SSRF, XXE, blind RCE,
DNS-exfiltration SQLi) where the response the target sends back gives no
visible signal at all - the proof is that the target itself made an
outbound DNS/HTTP request to a domain this engine controls, days or
milliseconds later, which is unambiguous: nothing else could have caused
that specific randomly-generated subdomain to be queried.

Uses ProjectDiscovery's public interactsh servers (oast.pro/.live/etc.) by
deliberate project choice - interaction metadata (source IP, raw
request/response, timestamp) transits a third party, which is why
constructing an OOBSession requires BOTH 'OUT_OF_BAND_TESTING' and
'THIRD_PARTY_SERVICE_TESTING' to be explicitly allowed in the active
scope, checked at construction time, not silently assumed.

Empirically verified (not just assumed from the tool's docs) against the
real public interactsh.com infrastructure: a stale installed client
version (1.2.2) received interactions but failed to decrypt them
(`[ERR] Could not unmarshal interaction data`) - upgrading to 1.4.1 fixed
this. If this engine ever silently stops seeing interactions, a stale
client version producing undecryptable ciphertext is the first thing to
check, not necessarily "the payload didn't fire".
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from gateway.policy_gateway import PolicyGateway, PolicyViolation

REQUIRED_TAGS = {"OUT_OF_BAND_TESTING", "THIRD_PARTY_SERVICE_TESTING"}
STARTUP_TIMEOUT_SECONDS = 20
DEFAULT_POLL_INTERVAL_SECONDS = 2.0


@dataclass
class Interaction:
    protocol: str  # "dns" | "http" | "smtp" | "ldap" | ...
    unique_id: str
    raw_request: str
    raw_response: str
    remote_address: str
    timestamp: str
    raw: dict = field(default_factory=dict)


class OOBSessionError(Exception):
    """Raised when the interactsh-client subprocess can't be started or
    doesn't produce payload domains within the startup timeout."""


class OOBSession:
    """One interactsh-client subprocess, generating `pool_size` unique
    callback domains and polling for interactions against any of them.

    Use as a context manager so the subprocess is always cleaned up:

        with OOBSession(gw, evidence_dir="evidence/x/oob") as oob:
            host = oob.get_host()
            # embed host in an SSRF/SQLi/etc. payload, send it...
            hit = oob.wait_for_interaction(host, timeout=15)
            if hit:
                # confirmed: the target actually reached our OOB domain
    """

    def __init__(
        self,
        gateway: PolicyGateway,
        evidence_dir: str | Path,
        pool_size: int = 5,
        binary: str = "interactsh-client",
    ):
        # Reuses the gateway's own check (not a reimplementation of it) so
        # this gets the same banned-tags-override-allowed-tags semantics
        # and the same audit log entry as every other technique check in
        # the project, rather than a second, subtly different code path.
        try:
            gateway.check_techniques(REQUIRED_TAGS)
        except PolicyViolation as e:
            raise PolicyViolation(
                f"{e} OOB testing uses a public third-party interactsh "
                f"server, which is why THIRD_PARTY_SERVICE_TESTING is "
                f"required in addition to OUT_OF_BAND_TESTING."
            ) from e
        if shutil.which(binary) is None:
            raise OOBSessionError(
                f"'{binary}' not found on PATH - install it via reconftw's "
                f"installer or 'go install github.com/projectdiscovery/"
                f"interactsh/cmd/interactsh-client@latest'."
            )

        self.gw = gateway
        self.evidence_dir = Path(evidence_dir)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.payload_file = self.evidence_dir / "oob_payloads.txt"
        self.output_file = self.evidence_dir / "oob_interactions.jsonl"
        for f in (self.payload_file, self.output_file):
            if f.exists():
                f.unlink()

        self._proc = subprocess.Popen(
            [
                binary, "-n", str(pool_size),
                "-ps", "-psf", str(self.payload_file),
                "-json", "-o", str(self.output_file),
                "-duc",  # disable update check - don't phone home on every run
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        self._pool: list[str] = self._wait_for_pool(pool_size)
        self._pool_index = 0
        self._output_offset = 0
        self._all_interactions: list[Interaction] = []

        self.gw.audit.log(
            event="oob_session_started",
            pool_size=len(self._pool),
            hosts=self._pool,
        )

    def _wait_for_pool(self, pool_size: int) -> list[str]:
        deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise OOBSessionError(
                    f"interactsh-client exited early (code "
                    f"{self._proc.returncode}) before producing payload domains."
                )
            if self.payload_file.exists():
                lines = [
                    l.strip() for l in self.payload_file.read_text().splitlines() if l.strip()
                ]
                if len(lines) >= pool_size:
                    return lines
            time.sleep(0.5)
        self.close()
        raise OOBSessionError(
            f"interactsh-client did not produce {pool_size} payload domain(s) "
            f"within {STARTUP_TIMEOUT_SECONDS}s - check network connectivity "
            f"to the public interactsh servers."
        )

    def get_host(self) -> str:
        """Returns the next unused callback domain from the pool."""
        if self._pool_index >= len(self._pool):
            raise OOBSessionError(
                f"OOB payload pool exhausted ({len(self._pool)} generated); "
                f"construct a new OOBSession with a larger pool_size."
            )
        host = self._pool[self._pool_index]
        self._pool_index += 1
        return host

    def _read_new_interactions(self) -> list[Interaction]:
        """Reads any new interaction lines from the output file and appends
        them to self._all_interactions (the accumulating, never-discarded
        record of every interaction seen all session). Returns just the
        newly-read ones.

        This two-stage design (read-and-accumulate here, match-against-the-
        accumulated-list in wait_for_interaction) exists because of a real
        bug found during testing: an earlier version had wait_for_interaction
        read directly from the file offset and simply skip non-matching
        interactions, which silently discarded them - if host B's
        interaction arrived while something else was waiting on host A,
        it was gone forever by the time anything later asked about host B.
        Accumulating every interaction ever seen, and having callers filter
        against that accumulated list rather than against a one-shot read,
        fixes this: nothing is ever lost regardless of poll/wait ordering.
        """
        if not self.output_file.exists():
            return []
        text = self.output_file.read_text()
        new_text = text[self._output_offset:]
        self._output_offset = len(text)

        new_interactions = []
        for line in new_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            new_interactions.append(
                Interaction(
                    protocol=data.get("protocol", ""),
                    unique_id=data.get("unique-id", ""),
                    raw_request=data.get("raw-request", ""),
                    raw_response=data.get("raw-response", ""),
                    remote_address=data.get("remote-address", ""),
                    timestamp=data.get("timestamp", ""),
                    raw=data,
                )
            )
        if new_interactions:
            self.gw.audit.log(
                event="oob_interactions_received",
                count=len(new_interactions),
                protocols=[i.protocol for i in new_interactions],
            )
        self._all_interactions.extend(new_interactions)
        return new_interactions

    def poll(self) -> list[Interaction]:
        """Reads any new interaction lines written since the last poll.
        Returns only the newly-seen ones, but (unlike a naive 'read and
        discard anything that isn't what I'm looking for' approach) every
        interaction this returns is also retained internally, so a later
        wait_for_interaction() call for a DIFFERENT host can still find it -
        see _read_new_interactions' docstring for why this matters."""
        return self._read_new_interactions()

    def wait_for_interaction(
        self, host: str, timeout: float = 15.0,
        poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
        protocol: str | None = None,
    ) -> Interaction | None:
        """Waits for an interaction matching `host`'s unique-id prefix,
        checking both interactions already accumulated (from any earlier
        poll()/wait_for_interaction() call on this session, for ANY host)
        and newly arriving ones, until `timeout` elapses. Returns the first
        match, or None. Consumes the match so a later call for the same
        host won't return it again.

        `protocol` optionally restricts which interaction type counts as a
        match (e.g. "http"). This matters because many real callbacks
        (e.g. a target fetching a URL) trigger a DNS lookup BEFORE the
        actual HTTP request - confirmed empirically: an HTTP-only test
        without this filter returned the earlier DNS interaction instead
        of waiting for the HTTP one that followed a moment later. Pass
        protocol=None (default) to accept the first interaction of any
        kind, which is what a DNS-only payload (e.g. `nslookup` in a SQLi
        payload) actually wants.
        """
        unique_id_prefix = host.split(".")[0].lower()

        def _find_and_consume() -> Interaction | None:
            for i, interaction in enumerate(self._all_interactions):
                if interaction.unique_id.lower() != unique_id_prefix:
                    continue
                if protocol is not None and interaction.protocol != protocol:
                    continue
                return self._all_interactions.pop(i)
            return None

        match = _find_and_consume()
        if match:
            return match

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self._read_new_interactions()
            match = _find_and_consume()
            if match:
                return match
            time.sleep(poll_interval)
        return None

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self.gw.audit.log(event="oob_session_closed")

    def __enter__(self) -> "OOBSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
