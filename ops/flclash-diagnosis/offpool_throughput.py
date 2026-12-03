"""Compare the stock engine on an isolated Oracle peer without allocating a subscription."""

import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
import sys
import tempfile
import time

from ci_mtu import render_config
from private_relay import profile_through_relay, relay
from throughput import DIRECT, HOST, PROXY, running_core, transfer, verify_exit
from giant import public_address


STREAMS = 4
ADDRESS = ipaddress.IPv4Address('5.180.211.133')
TEST_IP = '10.254.254.254'
SECOND_PROXY = ['--socks5', '127.0.0.1:7892', '--noproxy', '']
LOCAL_BYTES = 16 * 1024 * 1024


def wave(address, route, *, upload, amount_mib, repeats=1, secondary_route=None):
    routes = (route,) if secondary_route is None else (route, secondary_route)

    def stream(route):
        return [transfer(address, route, upload=upload, limit_rate='3M', amount_mib=amount_mib)
                for _ in range(repeats)]

    started = time.monotonic()
    with ThreadPoolExecutor(STREAMS) as executor:
        pending = [executor.submit(stream, routes[index % len(routes)]) for index in range(STREAMS)]
        rows = [request for test in pending for request in test.result()]
    seconds = time.monotonic() - started
    complete = all(row['status'] == 'complete' for row in rows)
    size = sum(row['bytes'] for row in rows)
    return {'completed': complete, 'bytes': size, 'elapsed_ms': round(seconds * 1000),
            'mbps': round(size * 8 / seconds / 1e6, 2) if complete else None, 'streams': rows}


def sample(address, route, *, amount_mib=None):
    return {'download': wave(address, route, upload=False, amount_mib=amount_mib),
            'upload': wave(address, route, upload=True, amount_mib=amount_mib)}


def snapshot(child):
    child.stdin.write('STATS\n')
    child.stdin.flush()
    if not select.select([child.stdout], [], [], 8)[0]:
        raise RuntimeError('OFFPOOL_STATS_TIMED_OUT')
    result = json.loads(child.stdout.readline(1024))
    if result['status'] != 'STATS' or any(type(result[key]) is not int or result[key] < 0 for key in ('rx', 'tx')):
        raise RuntimeError('OFFPOOL_STATS_INVALID')
    return result


def measure(binary, command):
    catalog = json.loads((Path(__file__).resolve().parents[2] / 'ops/network/endpoints.json').read_bytes())
    expected = catalog['primary']['public_ipv4']
    if public_address(HOST, 443) != ADDRESS:
        raise RuntimeError('OFFPOOL_FIXED_TEST_ORIGIN_CHANGED')
    if str(verify_exit(ADDRESS, DIRECT)) == expected:
        raise RuntimeError('OFFPOOL_CLIENT_DIRECT_ROUTE_NOT_INDEPENDENT')
    print('OFFPOOL_CLOUVIDER_DIRECT=' + json.dumps(sample(ADDRESS, DIRECT)), flush=True)
    origin = subprocess.run(command, input='{"origin_direct":true}\n', text=True, capture_output=True, timeout=55)
    if origin.returncode or len(origin.stdout) > 8192:
        raise RuntimeError('OFFPOOL_ORACLE_DIRECT_REFERENCE_UNAVAILABLE')
    reference = json.loads(origin.stdout)
    if reference['family'] != 4:
        raise RuntimeError('OFFPOOL_ORACLE_REFERENCE_UNVERIFIED')
    print('OFFPOOL_ORACLE_DIRECT=' + json.dumps(reference), flush=True)
    private = subprocess.check_output(['wg', 'genkey'], text=True, timeout=5).strip()
    public = subprocess.check_output(['wg', 'pubkey'], input=private + '\n', text=True, timeout=5).strip()
    password = secrets.token_urlsafe(32)
    with relay(command, {'peer_public_key': public, 'password': password}) as (receipt, child):
        if (receipt['client'] != TEST_IP or receipt['endpoint'] != expected
                or len(base64.b64decode(receipt['wireguard_public_key'], validate=True)) != 32):
            raise RuntimeError('OFFPOOL_RELAY_IDENTITY_UNVERIFIED')
        original = render_config(receipt['wireguard_public_key'], private)
        node, = original['proxies']
        node.update(ip=TEST_IP, server=expected)
        nested = profile_through_relay(original, password, receipt)
        paced = deepcopy(nested)
        paced['proxies'][1].update(up='72 Mbps', down='62 Mbps')
        for index, profiles in enumerate(((nested, paced), (paced, nested)), 1):
            for profile in profiles:
                before = snapshot(child)
                with running_core(binary, profile):
                    verify_exit(ADDRESS, PROXY, expected)
                    result = sample(ADDRESS, PROXY)
                after = snapshot(child)
                deltas = {key: after[key] - before[key] for key in ('rx', 'tx')}
                if min(deltas.values()) <= 0:
                    raise RuntimeError('OFFPOOL_PEER_TRANSFER_NOT_OBSERVED')
                arm = 'nested_default' if profile is nested else 'nested_paced'
                print('OFFPOOL_CLOUVIDER_SAMPLE=' + json.dumps({
                    'round': index, 'arm': arm, 'peer_bytes': deltas, **result,
                }), flush=True)


def hysteria_test_profile(endpoint, password, fingerprint):
    node = {'type': 'hysteria2', 'server': endpoint, 'port': 8443,
            'password': password, 'sni': 'oracle-flclash-relay.invalid', 'fingerprint': fingerprint,
            'skip-cert-verify': False, 'up': '42 Mbps', 'down': '35 Mbps'}
    nodes = [dict(node, name=name) for name in ('Benchmark A', 'Benchmark B')]
    return {'mixed-port': 7890, 'allow-lan': False, 'bind-address': '127.0.0.1', 'ipv6': False,
            'mode': 'rule', 'tun': {'enable': False}, 'experimental': {'quic-go-disable-gso': True},
            'proxies': nodes, 'listeners': [{'name': 'benchmark-second', 'type': 'mixed',
                                          'listen': '127.0.0.1', 'port': 7892}],
            'rules': ['IN-NAME,benchmark-second,Benchmark B', 'MATCH,Benchmark A']}


def measure_direct_hysteria(binary, command):
    catalog = json.loads((Path(__file__).resolve().parents[2] / 'ops/network/endpoints.json').read_bytes())
    expected = catalog['primary']['public_ipv4']
    if public_address(HOST, 443) != ADDRESS:
        raise RuntimeError('OFFPOOL_FIXED_TEST_ORIGIN_CHANGED')
    direct = verify_exit(ADDRESS, DIRECT)
    if str(direct) == expected:
        raise RuntimeError('OFFPOOL_CLIENT_DIRECT_ROUTE_NOT_INDEPENDENT')

    def sustained(route, secondary_route=None):
        return {'download': wave(ADDRESS, route, upload=False, amount_mib=16, secondary_route=secondary_route),
                # The fixed origin rejects 16 MiB requests with HTTP 413.
                'upload': wave(ADDRESS, route, upload=True, amount_mib=4, repeats=4,
                               secondary_route=secondary_route)}

    print('OFFPOOL_CLOUVIDER_DIRECT=' + json.dumps(sustained(DIRECT)), flush=True)
    password = secrets.token_urlsafe(32)
    with relay(command, {'direct_source': str(direct), 'password': password}, port=8443) as (receipt, _):
        if receipt['gateway'] != expected:
            raise RuntimeError('OFFPOOL_RELAY_IDENTITY_UNVERIFIED')
        baseline = hysteria_test_profile(expected, password, receipt['fingerprint'])
        # An automatic health check cannot reach its default target from the isolated relay.
        # Send two streams per listener to exercise both QUIC sessions without health probes.
        with running_core(binary, baseline):
            verify_exit(ADDRESS, PROXY, expected)
            verify_exit(ADDRESS, SECOND_PROXY, expected)
            result = sustained(PROXY, SECOND_PROXY)
        arm = 'direct_hysteria_two_fixed_sessions'
        print('OFFPOOL_CLOUVIDER_SAMPLE=' + json.dumps({'arm': arm, **result}), flush=True)


def local_curl(port, route, path):
    return ['curl', '-q', '--silent', '--show-error', '--fail', '--http1.1', '--proto', '=http',
            '--connect-timeout', '6', '--max-time', '20', '--header', '@-', *route,
            f'http://127.0.0.1:{port}/{path}']


def core_udp_sockets(binary):
    children = subprocess.check_output(['ps', '--ppid', str(os.getpid()), '-o', 'pid='], text=True, timeout=5).split()
    pids = [pid for pid in children if Path(f'/proc/{pid}/exe').resolve() == Path(binary)]
    if len(pids) != 1:
        raise RuntimeError('OFFPOOL_LOCAL_CORE_IDENTITY_UNVERIFIED')
    output = subprocess.check_output(['ss', '-H', '-a', '-n', '-u', '-p'], text=True, timeout=5)
    return {int(fd) for fd in re.findall(fr'\bpid={pids[0]},fd=(\d+)', output)}


def verify_local_sessions(binary, port, header):
    previous = core_udp_sockets(binary)
    for route in (PROXY, SECOND_PROXY):
        result = subprocess.run([*local_curl(port, route, 'ready'), '--max-filesize', '2'],
                                input=header, capture_output=True, timeout=23)
        if result.returncode or result.stdout != b'ok':
            raise RuntimeError('OFFPOOL_LOCAL_SESSION_UNVERIFIED')
        current = core_udp_sockets(binary)
        if not current - previous or not previous <= current:
            raise RuntimeError('OFFPOOL_INDEPENDENT_QUIC_SOCKET_UNVERIFIED')
        previous = current


def local_wave(port, header, directory, digest, *, upload):
    direction = 'upload' if upload else 'download'

    def stream(index, route):
        target = directory / f'received-{index}'
        arguments = local_curl(port, route, f'{direction}/{index}')
        arguments.extend(['--limit-rate', '3M', '--write-out', '%{json}'])
        if upload:
            arguments.extend(['--header', 'Expect:', '--header', 'Content-Type: application/octet-stream',
                              '--data-binary', '@' + str(directory / 'payload'), '--max-filesize', '16',
                              '--output', os.devnull])
        else:
            arguments.extend(['--max-filesize', str(LOCAL_BYTES), '--output', str(target)])
        result = subprocess.run(arguments, input=header, capture_output=True, timeout=23)
        elapsed = time.monotonic()
        stats = json.loads(result.stdout) if result.stdout else {}
        status = stats.get('http_code', 0)
        size = int(stats.get('size_upload' if upload else 'size_download', 0))
        complete = not result.returncode and size == LOCAL_BYTES and status == (204 if upload else 200)
        if complete and not upload:
            with target.open('rb') as contents:
                complete = hashlib.file_digest(contents, 'sha256').digest() == digest
        target.unlink(missing_ok=True)
        return elapsed, {'complete': complete, 'bytes': size, 'http': status, 'curl_exit': result.returncode}

    started = time.monotonic()
    with ThreadPoolExecutor(STREAMS) as executor:
        pending = [executor.submit(stream, index, route) for index, route in enumerate((PROXY, SECOND_PROXY) * 2)]
        samples = [worker.result() for worker in pending]
    seconds = max(ended for ended, _ in samples) - started
    rows = [row for _, row in samples]
    complete = all(row['complete'] for row in rows)
    size = sum(row['bytes'] for row in rows)
    return {'completed': complete, 'bytes': size, 'elapsed_ms': round(seconds * 1000),
            'mbps': round(size * 8 / seconds / 1e6, 2) if complete else None, 'streams': rows}


def local_observation(child):
    child.stdin.write('STATS\n')
    child.stdin.flush()
    if not select.select([child.stdout], [], [], 15)[0]:
        raise RuntimeError('OFFPOOL_LOCAL_HOST_STATS_TIMED_OUT')
    record = json.loads(child.stdout.readline(2048))
    seconds = record.get('seconds')
    if (record.get('status') != 'STATS' or record.get('scope') != 'host_aggregate' or
            type(seconds) not in (int, float) or not 0 <= seconds <= 100):
        raise RuntimeError('OFFPOOL_LOCAL_HOST_STATS_INVALID')
    counters = {section: {key: value for key, value in record[section].items()
                         if re.fullmatch(r'[a-zA-Z_]{1,25}', key) and type(value) is int and 0 <= value < 1 << 63}
                for section in ('udp', 'nic', 'qdisc')}
    return {'scope': 'host_aggregate', 'seconds': seconds, **counters}


def measure_local_hysteria(binary, command):
    catalog = json.loads((Path(__file__).resolve().parents[2] / 'ops/network/endpoints.json').read_bytes())
    expected = catalog['primary']['public_ipv4']
    if public_address(HOST, 443) != ADDRESS:
        raise RuntimeError('OFFPOOL_FIXED_TEST_ORIGIN_CHANGED')
    direct = verify_exit(ADDRESS, DIRECT)
    if str(direct) == expected:
        raise RuntimeError('OFFPOOL_CLIENT_DIRECT_ROUTE_NOT_INDEPENDENT')
    password = secrets.token_urlsafe(32)
    request = {'direct_source': str(direct), 'password': password, 'local_receiver': True}
    with relay(command, request, port=8443) as (receipt, child):
        port, token = receipt.get('receiver_port'), receipt.get('receiver_token')
        if (receipt['gateway'] != expected or receipt.get('receiver_bytes') != LOCAL_BYTES or
                type(port) is not int or not 1024 <= port <= 65535 or
                not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', token)):
            raise RuntimeError('OFFPOOL_LOCAL_RECEIPT_UNVERIFIED')
        config = hysteria_test_profile(expected, password, receipt['fingerprint'])
        allow_gso = os.environ.get('BENCHMARK_ALLOW_QUIC_GSO') == 'true'
        if allow_gso:
            config.pop('experimental')
        print('OFFPOOL_LOCAL_ORIGIN_CONFIG=' + json.dumps({'allow_client_gso': allow_gso}), flush=True)
        header = f'X-FlClash-Probe: {token}\n'.encode('ascii')
        payload = hashlib.shake_256(token.encode('ascii')).digest(LOCAL_BYTES)
        digest = hashlib.sha256(payload).digest()
        with tempfile.TemporaryDirectory(prefix='flclash-local-origin-') as working:
            directory = Path(working)
            (directory / 'payload').write_bytes(payload)
            with running_core(binary, config):
                verify_local_sessions(binary, port, header)
                complete = True
                for direction in ('download', 'upload'):
                    sample = local_wave(port, header, directory, digest, upload=direction == 'upload')
                    complete = complete and sample['completed']
                    print('OFFPOOL_LOCAL_ORIGIN_WAVE=' + json.dumps({'direction': direction, **sample}), flush=True)
                print('OFFPOOL_LOCAL_ORIGIN_HOST=' + json.dumps(local_observation(child)), flush=True)
                if not complete:
                    raise RuntimeError('OFFPOOL_LOCAL_ORIGIN_TRANSFER_INCOMPLETE')


if __name__ == '__main__':
    try:
        if len(sys.argv) < 4 or not re.fullmatch(r'preflight [a-f0-9]{40}', sys.argv[-1]):
            raise RuntimeError('OFFPOOL_PINNED_PREFLIGHT_REQUIRED')
        test = {'private-direct-hysteria': measure_direct_hysteria, 'private-direct-local-origin': measure_local_hysteria
                }.get(os.environ.get('BENCHMARK_ORIGIN'), measure)
        test(str(Path(sys.argv[1]).resolve()), sys.argv[2:])
    except Exception as error:
        code = str(error)
        if not isinstance(error, RuntimeError) or not re.fullmatch(r'[A-Z0-9_]{1,90}', code):
            code = type(error).__name__
        print('OFFPOOL_SPEED_ERROR=' + code, flush=True)
        sys.exit(1)
