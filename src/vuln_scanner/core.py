"""Core scanning logic."""

from typing import Dict, Iterable, List, Optional

from .scanner import parse_target, resolve_hostname, scan_target


def scan(
    target: str,
    vulns: Iterable[Dict[str, str]],
    ports: Optional[Iterable[int]] = None,
    timeout: float = 1.0,
    threads: int = 10,
    enable_plugins: Optional[Iterable[str]] = None,
    disable_plugins: Optional[Iterable[str]] = None,
    banner_bytes: int = 1024,
    resolve_dns: bool = True,
    scan_mode: str = "quick",
) -> List[Dict[str, str]]:
    """Perform a scan of the given target using provided vulnerability data.
    
    Args:
        target: Target to scan (can be IP, hostname, or URL).
        vulns: Vulnerability records to correlate.
        ports: Optional list of ports to scan.
        timeout: Socket timeout in seconds.
        threads: Number of worker threads.
        enable_plugins: Plugins to enable.
        disable_plugins: Plugins to disable.
        banner_bytes: Number of bytes to read from banner.
        resolve_dns: Whether to resolve hostname to IP.
        scan_mode: Scan mode - "quick" (common ports), "full" (all 65535 ports),
                   "web" (web ports), or "custom" (user specified).
    """
    # Parse target (can be URL, IP:port, or hostname:port)
    host, port_from_target, original_target = parse_target(target)
    
    # Add port from target to scan list
    scan_ports = list(ports) if ports else []
    if port_from_target and port_from_target not in scan_ports:
        scan_ports.insert(0, port_from_target)
    
    # Resolve hostname to IP if needed
    resolved_ip = None
    if resolve_dns and host:
        resolved_ip = resolve_hostname(host)
    
    # Use resolved IP for scanning, fall back to original host
    scan_target_addr = resolved_ip if resolved_ip else host
    
    if not scan_target_addr:
        raise ValueError(f"Invalid target: {target}")
    
    # Add DNS resolution info to results
    results = scan_target(
        scan_target_addr,
        vulns,
        ports=scan_ports if scan_ports else None,
        timeout=timeout,
        threads=threads,
        plugins=None,
        enable_plugins=enable_plugins,
        disable_plugins=disable_plugins,
        banner_bytes=banner_bytes,
        scan_mode=scan_mode,
    )
    
    # Add original target info to results
    for r in results:
        r['original_target'] = original_target
        if resolved_ip:
            r['resolved_ip'] = resolved_ip
    
    return results
