"""Derived explanations of plans and redacted evidence, never verification facts.

No provider is called and no command is executed. Every transcript line has a
classification; unfamiliar text remains explicitly uninterpreted. Explanations
can be paged without dropping stdout, stderr or failed-attempt evidence.
"""
import re
import shlex

from modules.explanation_catalog import (
    COMMON_OPTIONS, DEPENDENCY_MEANINGS, OPTION_MEANINGS, PHASE_MEANINGS, TOOL_PROFILES,
)
from modules.exploitation_examples import exploitation_example
from modules.outcomes import SUCCESS, outcome

VERSION = 'explanations-v2'
PAGE_SIZE = 60
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
PORT = re.compile(r'^(\d+)/(tcp|udp)\s+(open\|filtered|closed\|filtered|open|closed|filtered|unfiltered)\s+(\S+)(?:\s+(.*))?$', re.I)
STATUS = re.compile(r'^HTTP/(\d(?:\.\d)?)\s+([1-5]\d\d)(?:\s+(.*))?$', re.I)
HEADER = re.compile(r'^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$')
NUCLEI = re.compile(r'^\[([^\]]+)\]\s+(?:\[([^\]]+)\]\s+)?\[(critical|high|medium|low|info)\]\s+(\S+)', re.I)
ZAP = re.compile(r'^(PASS|WARN|FAIL|INFO)(?:-(?:NEW|IN_PROGRESS|INPROG))?:\s+(.+?)\s+\[(\d+)\](?:\s+x\s+(\d+))?$', re.I)
UNKNOWN_LIMIT = 'This text has no recognized evidence format. Read the exact line with the tool documentation; it is not treated as proof of a weakness.'


def _text(value):
    return value if isinstance(value, str) else ''


def _plain(value):
    return ANSI.sub('', _text(value)).strip()


def _profile(tool):
    return TOOL_PROFILES.get(tool, (
        'Run the operator-specified check.',
        'The operator must connect this command to the assessment objective and prerequisites.',
        'Tool-specific output; inspect the exact recorded transcript.',
        'This tool has no curated interpretation. Successful execution alone does not establish a security result.',
        'Review the tool documentation and the exact behavior before drawing a conclusion.'))


def _option_meaning(tool, flag):
    specific = OPTION_MEANINGS.get(tool, {})
    if flag in specific:
        return specific[flag]
    # Only use shared aliases when the tool actually declares the flag.
    if flag in COMMON_OPTIONS:
        return COMMON_OPTIONS[flag]
    if tool == 'nmap' and re.fullmatch(r'-T[0-5]', flag):
        return f'Choose nmap timing profile {flag[-1]}; higher profiles make more aggressive timing assumptions.'
    if tool == 'dig' and flag.startswith('+time='):
        return 'Set the DNS query timeout in seconds.'
    if tool == 'sslscan' and flag in ('--ssl2', '--ssl3', '--tls10', '--tls11', '--tls12', '--tls13', '--tlsall'):
        return 'Restrict the protocol tests to the version(s) named by this option.'
    if tool == 'sslscan' and flag.startswith('--starttls-'):
        return 'Negotiate the named application protocol before upgrading the connection to TLS.'
    return ''


def command_parts(tool, command):
    """Explain every argv item, preserving tool-specific flag meanings."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        return [{'token': command, 'meaning': 'The command has incomplete quoting and cannot be reliably split into arguments.', 'known': False}]
    if not tokens:
        return []
    from modules.policy_engine import policy_engine
    spec = policy_engine.tool_registry().get(tool, {})
    bools = set(spec.get('bool_flags', ())) | set(spec.get('aggressive_bool_flags', ()))
    values = set(spec.get('value_flags', ())) | set(spec.get('aggressive_value_flags', ()))
    targets = set(spec.get('target_flags', ()))
    rows = [{'token': tokens[0], 'meaning': f'Start {tool}.' if tokens[0] == tool else f'The executable differs from the declared tool {tool}; review the command.', 'known': tokens[0] == tool}]
    pending = None
    positional_index = 0
    for token in tokens[1:]:
        if pending:
            meaning = f'Value for {pending}.'
            if pending in targets:
                meaning += ' This is the requested destination; authorization is checked separately.'
            elif tool == 'msfconsole' and pending in ('-x', '--execute-command'):
                meaning += ' ' + explain_resource_script(token)
            rows.append({'token': token, 'meaning': meaning, 'known': True})
            pending = None
            continue
        flag, equals, _ = token.partition('=')
        recognized = token in bools or flag in values or flag in targets
        meaning = _option_meaning(tool, token) or _option_meaning(tool, flag)
        # curl is the only supported tool with POSIX bundled short flags.
        if tool == 'curl' and token.startswith('-') and not token.startswith('--') and len(token) > 2:
            flags = ['-' + c for c in token[1:]]
            if all(f in bools for f in flags):
                meaning = ' '.join(f'{f}: {_option_meaning(tool, f) or "Tool switch."}' for f in flags)
                recognized = True
        if not recognized and any(re.fullmatch(pattern, token) for pattern in spec.get('attached_patterns', ())):
            recognized = True
            if not meaning and tool == 'nmap' and token.startswith('-p'):
                meaning = 'Select the attached port list or range.'
        if token.startswith('-') or (tool == 'dig' and token.startswith('+')):
            rows.append({'token': token, 'meaning': meaning or 'No curated meaning is available for this option. Review the tool documentation before approval.', 'known': bool(meaning)})
            if recognized and not equals and flag in values | targets:
                pending = flag
        else:
            if spec.get('offline'):
                meaning = 'Offline catalogue search term; this is not a network destination.'
            elif tool == 'nxc' and positional_index == 0:
                meaning = 'Select the application protocol, such as SMB or SSH.'
            elif tool == 'dig' and token.startswith('@'):
                meaning = 'DNS resolver to query; this is separate from the target name.'
            elif tool == 'dig' and token.upper() in {'A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR', 'SRV', 'ANY'}:
                meaning = 'DNS record type requested by this query.'
            elif tool == 'ssh' and positional_index > 0:
                meaning = 'Part of the requested remote command; this is subject to the remote-command policy.'
            elif tool == 'nslookup' and positional_index > 0:
                meaning = 'DNS resolver address, separate from the name being resolved.'
            else:
                meaning = 'Positional input or destination for this tool; it must be reviewed against the authorized scope.'
            rows.append({'token': token, 'meaning': meaning, 'known': bool(spec)})
            positional_index += 1
    return rows


def explain_resource_script(script):
    meanings = []
    for statement in script.split(';'):
        statement = statement.strip()
        verb, _, rest = statement.partition(' ')
        description = {'use': 'select the module', 'set': 'set a module input',
                       'run': 'run the selected module', 'check': 'ask the module to check applicability',
                       'exploit': 'run the selected exploit module', 'sessions': 'inspect or use recorded sessions',
                       'exit': 'close the console', 'back': 'leave the selected module'}.get(verb.lower())
        if statement:
            meanings.append(f'{statement}: {description or "uncatalogued console statement"}.')
    return ' '.join(meanings)


def explain_step(step, dependencies=None):
    tool, command = _text(step.get('tool')), _text(step.get('command'))
    purpose, why, expected, limitation, follow_up = _profile(tool)
    if tool == 'nmap' and re.search(r'(?:^|\s)-s[nP](?:\s|$)', command):
        purpose = 'Discover which authorized addresses respond to host-discovery probes.'
        expected = 'Host report blocks and host-up summaries; this command does not scan service ports.'
    if tool == 'curl' and any(t in command for t in ('--data', ' -d ', '--json')):
        purpose = 'Send the explicitly specified application input and observe its response.'
        expected = 'Application response content and HTTP diagnostics for the supplied request body.'
    reasons = []
    for dependency in dependencies or []:
        reasons.append(f'{dependency.get("step", "Prerequisite")}: {DEPENDENCY_MEANINGS.get(dependency.get("condition", "succeeded"), "requires the stated branch condition")}.')
    raw_driven = step.get('driven_by')
    driven = [str(value) for value in (raw_driven if isinstance(raw_driven, list) else [])[:50] if type(value) is int]
    if driven:
        reasons.append('The planner cites finding(s) ' + ', '.join('#' + value for value in driven) + ' as motivation. Review those findings before approving.')
    return {'version': VERSION, 'tool': tool, 'command': command, 'reason': _text(step.get('reason')),
            'phase': step.get('phase') or 'recon', 'purpose': purpose, 'why': why,
            'phase_meaning': PHASE_MEANINGS.get(step.get('phase') or 'recon', 'Review the purpose of this custom phase.'),
            'expected_output': expected, 'limitation': limitation, 'next_step': follow_up,
            'prerequisites': reasons, 'command_parts': command_parts(tool, command),
            'source_step': {key: step.get(key) for key in ('tool', 'command', 'reason', 'phase', 'driven_by', 'scenario_node')}}


def explain_plan(plan, scenario=None):
    definitions = {node['id']: node for node in ((scenario or {}).get('definition') or {}).get('steps', [])}
    return [explain_step(step, definitions.get(step.get('scenario_node'), {}).get('depends_on')) for step in plan]


def _result(kind, meaning, limitation='', fields=None):
    return {'kind': kind, 'meaning': meaning, 'limitation': limitation, 'fields': fields or []}


def _field(name, value, meaning):
    return {'name': name, 'value': value, 'meaning': meaning}


def _describe_line(tool, text, stream='stdout', headers=False):
    """Explain recognized facts; never use scanner text as instructions."""
    line = _plain(text)
    if not line:
        return _result('separator', 'A blank line separates output sections; it records no security result.')
    if re.search(r'\[(?:stdout|stderr|output) truncated\]', line, re.I):
        return _result('coverage', 'The capture limit was reached and part of this stream was not retained.', 'Conclusions can use only the captured evidence; missing content cannot be inferred.')
    # A sqlmap CRITICAL confirmation is a result, not a process error.
    if tool == 'sqlmap':
        from modules.verification import confirmation_match
        match = confirmation_match(line)
        if match:
            return _result('verification', f'sqlmap reports an injection in parameter {match.group("param")}. The input influenced database-query behavior.',
                           'This supports confirmation only for the matching endpoint and parameter in a successful run. It does not establish a full database dump or operating-system access.',
                           [_field('Parameter', match.group('param'), 'The tested input name.'), _field('Technique', match.group('technique') or 'not named', 'The reported injection method.')])
        metadata = re.search(r'(back-end DBMS|banner|current user|current database|hostname|current user is DBA):\s*(.+)', line, re.I)
        if metadata:
            return _result('metadata', f'{metadata.group(1)} identifies the database fact reported by this test: {metadata.group(2)}.',
                           'Metadata describes this test context. A banner alone does not verify injection or administrator access.')
        if re.search(r'not (?:seem to be )?injectable|not vulnerable|no injectable|all tested parameters.*not', line, re.I):
            return _result('negative_result', 'The tool did not demonstrate injection with the inputs and techniques it tested.', 'This is bounded negative evidence; other parameters, techniques and authenticated routes may have different coverage.')
        if 'testing' in line.lower() or 'heuristic' in line.lower():
            return _result('progress', 'sqlmap is describing a test or heuristic candidate.', 'A test being attempted or a heuristic suspicion is not an injection confirmation.')
    if tool == 'nmap':
        match = PORT.match(line)
        if match:
            port, transport, state, service, version = match.groups()
            states = {'open': 'A service accepted the probe on this port.', 'closed': 'The host replied but no service accepted the tested port.',
                      'filtered': 'Filtering or a missing response prevented a reliable open/closed decision.',
                      'unfiltered': 'The port responded, but this scan type cannot decide whether it is open.',
                      'open|filtered': 'No response distinguished an open service from filtering.',
                      'closed|filtered': 'The scan could not distinguish a closed port from filtering.'}
            return _result('service', f'{port}/{transport}: {states.get(state.lower(), "An ambiguous port state was reported")} The service label is {service}.',
                           'A service name or version is a fingerprint. Check the actual component and patch level before claiming an exploit.',
                           [_field('Port', port, 'The numbered service endpoint.'), _field('Transport', transport, 'TCP uses connections; UDP uses datagrams.'),
                            _field('State', state, states.get(state.lower(), 'Ambiguous state.')),
                            _field('Service', service, 'A trailing ? marks tentative identification; a port-name guess may also be used.'),
                            _field('Version', version or 'not reported', 'Observed banner/fingerprint, not a guarantee of the installed build.')])
        if line.startswith('Nmap scan report for '):
            return _result('target', 'This begins the results for the named host; subsequent port rows belong to this host.', 'A report heading alone does not prove that the host is up.')
        if re.search(r'Host is up|hosts? up', line, re.I):
            return _result('reachability', 'The host-discovery summary reports responding hosts. Latency is the observed round-trip delay.', 'A responding host does not establish an open service or a vulnerability.')
        if line.startswith('PORT') or line.startswith('Nmap done:') or line.startswith('Starting Nmap') or line.startswith('Not shown:'):
            return _result('summary', 'Scan metadata, column headings or counts describe what nmap attempted and displayed.', 'Hidden or untested ports are outside the displayed evidence; scan completion is not a clean-system verdict.')
    if tool == 'curl':
        match = STATUS.match(line)
        if match:
            protocol, code, phrase = match.groups()
            classes = {'1': 'an interim response', '2': 'HTTP-level success', '3': 'a redirect or cache response',
                       '4': 'a request, resource or authorization error', '5': 'a server-side error'}
            return _result('http_status', f'HTTP {code} indicates {classes[code[0]]} for this request.',
                           'Status alone does not prove what data was returned, who was authenticated or whether a payload executed.',
                           [_field('HTTP version', protocol, 'The response protocol version.'), _field('Status', code, classes[code[0]]), _field('Reason phrase', phrase or 'not supplied', 'A human-readable status label, if supplied.')])
        derived = re.search(r'HTTP (\d{3}) response headers received: (.*?)\s+[—-]\s+([a-z-]+) absent\.', line, re.I)
        if derived:
            return _result('configuration', f'The analyzer received HTTP {derived[1]}, collected these header names: {derived[2]}, and did not find {derived[3]} in that response.',
                           'This is a derived absence observation, not a literal scanner line. It concerns that response; alternate protections and deployment context must be checked.')
        match = HEADER.match(line) if headers else None
        if match:
            name, value = match.groups()
            meanings = {
                'server': 'Discloses the server product or a configured banner.', 'x-powered-by': 'Discloses an application framework or runtime banner.',
                'content-type': 'Tells the browser which media type and character set the response contains.',
                'content-length': 'States the response size in bytes; a HEAD response can describe a body without sending it.',
                'location': 'Names a redirect destination; this line does not establish that the scanner followed it.',
                'content-security-policy': 'Restricts permitted browser content sources; frame-ancestors controls embedding.',
                'content-security-policy-report-only': 'Reports policy violations without blocking the content.',
                'x-frame-options': 'Controls whether another page can embed this page in a frame.',
                'x-content-type-options': 'With nosniff, prevents certain MIME-type confusion when loading resources.',
                'strict-transport-security': 'On a trusted HTTPS response, instructs the browser to use HTTPS for future visits.',
                'referrer-policy': 'Controls how much of a source URL is sent in the Referer header.',
                'cache-control': 'Controls response caching; sensitive responses may require no-store.',
                'www-authenticate': 'Advertises an authentication challenge for this response.',
            }
            if name.lower() == 'set-cookie':
                segments = [part.strip() for part in value.split(';')]
                attrs = {part.partition('=')[0].lower() for part in segments[1:]}
                return _result('cookie', 'The server asks the browser to store a cookie. Attributes control which requests include it and whether scripts can read it.',
                               'A cookie value is protected in ordinary evidence. A missing attribute needs a relevant attack path before it implies session compromise.',
                               [_field('Cookie', segments[0].partition('=')[0], 'The cookie name; the value is not needed to explain its controls.'),
                                _field('HttpOnly', 'present' if 'httponly' in attrs else 'absent', 'Blocks JavaScript from reading this cookie when present.'),
                                _field('Secure', 'present' if 'secure' in attrs else 'absent', 'Restricts transmission to secure connections when present.'),
                                _field('SameSite', next((p.partition('=')[2] for p in segments[1:] if p.lower().startswith('samesite=')), 'not specified'), 'Controls cross-site cookie transmission; browser defaults and request type matter.')])
            return _result('http_header', f'{name}: {meanings.get(name.lower(), "Response metadata supplied by the server; inspect this header\'s specification for its application meaning.")}',
                           'Header presence and a banner do not establish an exploitable weakness.',
                           [_field(name, value, meanings.get(name.lower(), 'The server-supplied header value.'))])
        error = re.search(r'curl:\s*\((\d+)\)', line)
        if error:
            codes = {'6': 'DNS resolution failed', '7': 'the connection could not be established', '22': 'an HTTP error triggered fail mode',
                     '28': 'the request timed out', '35': 'the TLS handshake failed', '60': 'certificate verification failed'}
            return _result('error', f'curl error {error[1]}: {codes.get(error[1], "the request failed; inspect the diagnostic")}.', 'This records a scanner/request failure and incomplete coverage, not evidence that the endpoint is secure.')
        if line.startswith(('< ', '> ', '* ')):
            return _result('diagnostic', 'curl verbose output describes response (<), request (>) or connection (*) details.', 'Diagnostics describe transport behavior; they do not by themselves verify application compromise.')
    if tool == 'nuclei':
        match = NUCLEI.match(line)
        if match:
            template, protocol, severity, url = match.groups()
            return _result('template_match', f'Template {template} matched its condition at {url}; the template author rates it {severity}.',
                           'The template ID and advisory must be reviewed for applicability. Informational matches identify facts; even a critical label is not proof of system compromise.',
                           [_field('Template', template, 'The detector and optional matcher identifier.'), _field('Protocol', protocol or 'not printed', 'The probe family.'),
                            _field('Scanner severity', severity, 'The template rating, distinct from independent verification.'), _field('URL', url, 'Where the matching condition was observed.')])
        if '"template-id"' in line:
            return _result('template_match', 'This is a structured nuclei result. Template, matcher, severity and matched-at fields identify the reported condition.', 'A JSON result still needs applicability and behavior verification.')
    if tool == 'zap-baseline.py':
        match = ZAP.match(line)
        if match:
            level, name, rule, count = match.groups()
            return _result('passive_rule', f'ZAP rule {rule} ({name}) returned {level}' + (f' for {count} occurrence(s).' if count else '.'),
                           'PASS means this rule did not alert on the crawled responses. WARN/FAIL are scan-policy alert levels, not evidence that an attacker successfully exploited the target.',
                           [_field('Level', level, 'PASS evaluated without an alert; WARN advisory; FAIL policy failure; INFO informational.'),
                            _field('Rule ID', rule, 'Look up this detector in the ZAP alert library.'), _field('Occurrences', count or 'not supplied', 'Alert instances, not a count of compromised systems.')])
        if re.match(r'https?://\S+(?:\s+\(\d{3}\))?$', line):
            return _result('location', 'This is an example URL observed for the preceding passive alert, optionally with its response status.', 'An example URL locates the observation; it does not demonstrate exploitation.')
        if re.search(r'^(?:FAIL-NEW|WARN-NEW):\s*\d|^PASS:\s*\d', line):
            return _result('summary', 'These are totals of rule-result categories from the passive crawl.', 'Totals summarize the evaluated crawl, not all routes or authenticated content.')
    if tool == 'whatweb':
        matches = list(re.finditer(r'([A-Za-z][A-Za-z0-9_-]+)\[([^\]]*)\]', line))
        if matches:
            return _result('fingerprint', 'The plugin labels describe markers and values observed in the HTTP response.',
                           'Technology markers and versions can be guesses or configured banners. Confirm the deployed component before selecting an exploit.',
                           [_field(m[1], m[2] or 'present', 'An observed value for this fingerprint plugin.') for m in matches])
    if tool == 'sslscan':
        match = re.search(r'(SSLv[23]|TLSv?1(?:\.[0-3])?)\s+(enabled|disabled)', line, re.I)
        if match:
            return _result('tls_protocol', f'The server {"accepted" if match[2].lower() == "enabled" else "rejected"} the tested {match[1]} negotiation.',
                           'An accepted legacy version needs a compatible client and attack conditions to be abused; a rejected version is a result for this negotiation only.')
        if re.search(r'Accepted|Rejected|Preferred', line, re.I):
            return _result('tls_cipher', 'This row describes whether the server accepted a cipher suite and its protocol/key strength.', 'The exact suite and client negotiation matter; a cipher listing alone is not evidence of intercepted traffic.')
        if re.search(r'Subject:|Issuer:|Not valid before:|Not valid after:|Signature Algorithm:|Public Key', line, re.I):
            return _result('certificate', 'This is certificate identity, issuer, validity or cryptographic metadata.', 'Read trust, hostname match and expiry together; certificate metadata does not establish application security.')
    if tool in ('dig', 'nslookup'):
        if line.startswith(('Server:', 'Address:')) and tool == 'nslookup':
            return _result('dns_metadata', 'This labels an address; the initial Server/Address block identifies the resolver, while later answers identify the queried target.', 'Do not substitute the resolver address for the target address.')
        if 'NXDOMAIN' in line or 'Non-existent domain' in line:
            return _result('negative_result', 'The selected resolver reports that the queried name does not exist.', 'The answer concerns this resolver and query; it does not establish absence of an asset in every DNS view.')
        if 'SERVFAIL' in line or 'REFUSED' in line:
            return _result('error', 'The DNS server failed or refused this query.', 'Resolution coverage is incomplete; no conclusion about service security follows.')
        if line.startswith(';;') or line.startswith('Non-authoritative answer'):
            return _result('dns_metadata', 'DNS status, section labels, resolver details or query statistics describe how the answer was obtained.', 'A non-authoritative answer is often cached, and is not by itself evidence of tampering.')
        match = re.match(r'(\S+)\s+(\d+)\s+(IN|CH)\s+(A|AAAA|CNAME|MX|NS|TXT|PTR|SOA|SRV)\s+(.+)', line)
        if match:
            return _result('dns_answer', f'{match[1]} has a {match[4]} record with value {match[5]}; TTL {match[2]} is the remaining cache lifetime in seconds.', 'DNS records describe naming, not reachable services or authorization to test an address.')
        if re.fullmatch(r'[0-9a-fA-F:.]+', line) or re.match(r'^(?:Name|Addresses|Aliases):', line):
            return _result('dns_answer', 'This is a DNS answer address or name. A short-format answer omits the resolver and status context.', 'Compare it with the authorized inventory before any service check.')
    if tool == 'traceroute':
        if re.match(r'^\d+\s+', line):
            return _result('network_hop', 'The leading number is the hop distance; addresses are responding routers and ms values are round-trip delays. * means a probe received no reply.', 'A silent hop can still forward traffic; this row does not prove a firewall weakness.')
        if line.lower().startswith('traceroute'):
            return _result('metadata', 'This heading identifies the destination and hop/probe limits for the route test.')
    if tool == 'searchsploit':
        if '|' in line and not set(line) <= {'-', '|', ' ', '+'} and 'Exploit Title' not in line:
            return _result('advisory', 'The left column is a matching public exploit title; the right column is its local catalogue path or identifier.', 'A search hit is a candidate advisory, not a verified exploit against the tested build.')
        if 'Exploit Title' in line or set(line) <= {'-', '|', ' ', '+'} or 'Shellcodes:' in line or 'Exploits:' in line:
            return _result('summary', 'This is a catalogue heading, separator or match summary.', 'The lookup does not execute the listed exploits or contact the target.')
    if tool == 'msfconsole':
        if re.search(r'(?:Meterpreter|Command shell) session \d+ opened', line, re.I):
            return _result('session', 'The module reports that a remote session opened.', 'Review the recorded host, account and session context. Session creation does not establish administrator privilege or persistent access.')
        if line.startswith('[+]'):
            return _result('module_result', 'The module reports a positive result; the text after the marker states the fact it observed.', 'For a version scanner this is a banner. A [+] marker alone does not prove code execution or a session.')
        if 'no session was created' in line.lower():
            return _result('negative_result', 'The module finished without establishing a remote session.', 'An unsuccessful session attempt neither proves the target is safe nor refutes every possible vulnerability.')
    if tool in ('nxc', 'hydra', 'ssh', 'smbclient', 'enum4linux-ng'):
        if re.search(r'NT_STATUS_|STATUS_LOGON_FAILURE|Authentication failed|Permission denied|login incorrect', line, re.I):
            return _result('negative_result', 'The requested authentication or resource operation was refused.', 'A refusal applies to this account, service and operation; connectivity failures and policy may also affect the test.')
        if tool == 'nxc' and 'Pwn3d!' in line:
            return _result('privilege', 'NetExec reports that its service-specific administrator-access check succeeded.', 'The exact service and privilege check matter; it does not establish domain-wide control.')
        if (tool == 'hydra' and re.search(r'login:\s*\S+\s+password:', line, re.I)) or (tool == 'nxc' and '[+]' in line):
            return _result('authentication', 'The tool reports an accepted credential for the named service/account.', 'This proves only the reported authentication context. Additional evidence is required for administrator access, file access or lateral compromise.')
        if tool == 'smbclient' and re.search(r'Sharename|Disk|IPC|NT_STATUS', line):
            return _result('share', 'This describes an advertised SMB share or share-operation result.', 'Share discovery, read permission and write permission require separate observations.')
        if tool == 'ssh' and re.search(r'uid=\d+|gid=\d+', line):
            return _result('identity', 'The identity command reports the remote user ID, group ID and group membership.', 'uid=0 indicates root for that execution context; other IDs require a privilege review.')
    # Errors precede generic logging, but cannot consume confirmed results above.
    if re.search(r'failed to connect|connection (?:refused|timed out)|could not resolve|timed out|not found|\[ERR(?:OR)?\]|\[ERROR\]|traceback|execution policy|worker stopped|cancelled', line, re.I):
        return _result('error', 'This diagnostic reports a failed, refused or interrupted operation; read its exact reason to identify the missing coverage.', 'A scanner failure is not evidence that the system is free of weaknesses.')
    if re.search(r'^\[(?:INF|INFO|DBG|DEBUG|WRN|WARNING|STATUS|DATA)\]|^\[\*\]|progress|requests:|templates:|percent|elapsed|ETA', line, re.I):
        return _result('progress', 'This is tool progress, setup or diagnostic information.', 'Progress and completion counts do not verify a vulnerability.')
    if stream == 'stderr':
        return _result('diagnostic', 'The tool wrote this line to its diagnostic stream. It may be progress, a warning or an error; inspect the literal text.', 'stderr is not automatically failure: the exit status and operation-specific result determine the outcome.')
    return _result('uninterpreted', UNKNOWN_LIMIT)


def supporting_highlights(tool, text, result):
    """Select literal supporting text, never invent a missing value or header."""
    line = _plain(text)
    kind = result['kind']
    if kind in {'uninterpreted', 'separator', 'progress', 'summary', 'diagnostic',
                'dns_metadata', 'target'} or (kind == 'metadata' and tool != 'sqlmap'):
        return []
    if kind == 'service':
        match = PORT.match(line)
        return [match[0]] if match else []
    if kind == 'http_status':
        match = STATUS.match(line)
        return [match[0]] if match else []
    if kind == 'tls_protocol':
        match = re.search(r'(SSLv[23]|TLSv?1(?:\.[0-3])?)\s+(enabled|disabled)', line, re.I)
        return [match[0]] if match else []
    if kind == 'fingerprint':
        return [match[0] for match in re.finditer(r'([A-Za-z][A-Za-z0-9_-]+)\[([^\]]*)\]', line)]
    if kind == 'cookie':
        # Include the cookie name and flags, without emphasizing its secret value.
        parts = [part.strip() for part in line.partition(':')[2].split(';')]
        return [line.partition(':')[0], parts[0].partition('=')[0], *parts[1:]]
    if kind == 'privilege':
        return ['Pwn3d!']
    if kind == 'identity':
        return [match[0] for match in re.finditer(r'\b(?:uid|gid|groups)=\S+', line)]
    if kind == 'configuration':
        match = re.search(r'[a-z-]+ absent', line, re.I)
        return [match[0]] if match else [line]
    if kind == 'verification' and tool == 'sqlmap':
        from modules.verification import confirmation_match
        match = confirmation_match(line)
        return [match[0]] if match else []
    # These formats express their observation in a complete result/diagnostic row.
    return [line] if line else []


def describe_line(tool, text, stream='stdout', headers=False):
    result = _describe_line(tool, text, stream, headers)
    return {**result, 'highlights': supporting_highlights(tool, text, result)}


def highlight_segments(text, highlights=None):
    """Split display text safely; capture data is untouched. Merge overlaps."""
    text = ANSI.sub('', _text(text))
    intervals = []
    for needle in set(highlights or []):
        if not needle:
            continue
        start = 0
        while (start := text.find(needle, start)) != -1:
            intervals.append((start, start + len(needle)))
            start += len(needle)
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    segments, cursor = [], 0
    for start, end in merged:
        if start > cursor:
            segments.append({'text': text[cursor:start], 'highlighted': False})
        segments.append({'text': text[start:end], 'highlighted': True})
        cursor = end
    if cursor < len(text):
        segments.append({'text': text[cursor:], 'highlighted': False})
    return segments


def transcript_segments(text, highlights=None, stream='stdout'):
    by_line = {row['line_number']: row.get('highlights', []) for row in highlights or []
               if (row.get('stream') or row.get('label')) == stream}
    return [segment for number, line in enumerate(_text(text).splitlines(keepends=True), 1)
            for segment in highlight_segments(line, by_line.get(number))]


def transcript_rows(execution):
    tool = execution.get('tool_name') or execution.get('tool') or ''
    rows = []
    for stream in ('stdout', 'stderr'):
        in_headers = False
        for number, line in enumerate(_text(execution.get(stream)).splitlines(), 1):
            cleaned = _plain(line)
            if tool == 'curl' and STATUS.match(cleaned):
                in_headers = True
            explained = describe_line(tool, line, stream, headers=in_headers)
            rows.append({'stream': stream, 'line_number': number, 'excerpt': line, **explained})
            if not cleaned:
                in_headers = False
    return rows


def explain_execution(execution, offset=0, limit=PAGE_SIZE):
    tool = execution.get('tool_name') or execution.get('tool') or ''
    state = outcome(tool, execution.get('return_code'), execution.get('stderr') or '', execution.get('state') or '')
    summaries = {
        'completed': 'The process completed successfully. Read the actual observations to decide what was tested and established.',
        'completed_with_findings': 'The scanner completed and signaled alert conditions. For ZAP, exit 1 means FAIL alerts and exit 2 means WARN alerts; these are results, not startup failures.',
        'failed': 'The process failed. Any retained observations are partial evidence; the intended coverage was not completed.',
        'timed_out': 'The time limit stopped the check. Partial output remains, but the unchecked work is inconclusive.',
        'cancelled': 'The check was cancelled. Retained output records partial work and cannot establish completion.',
        'interrupted': 'The check was interrupted before completion. A new approved attempt is needed for complete coverage.',
        'queued': 'The command is queued and has not established a result.',
        'running': 'The check is still running. Output is provisional until its final status is recorded.',
    }
    rows = transcript_rows(execution)
    observations = [row for row in rows if row['highlights']]
    return {'version': VERSION, 'state': state, 'summary': summaries[state],
            'exit_meaning': f'Exit {execution["return_code"]} is the tool process status; it is separate from HTTP status codes and vulnerability severity.' if execution.get('return_code') is not None else 'No final process exit status is recorded.',
            'limitation': _profile(tool)[3], 'next_step': _profile(tool)[4],
            'total_lines': len(rows), 'offset': offset, 'limit': limit, 'has_more': offset + limit < len(rows),
            'uninterpreted_lines': sum(row['kind'] == 'uninterpreted' for row in rows),
            'observations': observations[:5], 'observation_count': len(observations),
            # All lines are included here so paging explanations cannot remove
            # highlights from later output or the diagnostic stream.
            'output_highlights': [{'stream': row['stream'], 'line_number': row['line_number'],
                                   'highlights': row['highlights']} for row in observations],
            'lines': rows[offset:offset + limit],
            'empty_output': 'No stdout or stderr was recorded. Silence alone does not establish a clean result.' if not rows else ''}


class Transcripts(list):
    """Executions shared by many findings, with each stream cleaned only once."""

    def __init__(self, executions=()):
        super().__init__(executions)
        self._cleaned = {}

    def cleaned(self, position, stream):
        key = (position, stream)
        if key not in self._cleaned:
            lines = [_plain(raw) for raw in _text(self[position].get(stream)).splitlines()]
            self._cleaned[key] = (lines, '\n'.join(lines))
        return self._cleaned[key]


def _line_source(executions, tool, excerpt):
    """Find literal receipts only. Tool attribution alone is not a match."""
    sources = []
    if not excerpt:
        return sources
    for position, execution in enumerate(executions):
        if (execution.get('tool_name') or execution.get('tool')) != tool:
            continue
        for stream in ('stdout', 'stderr'):
            lines, joined = executions.cleaned(position, stream)
            # An excerpt is one line, so a miss here rules out every line.
            if excerpt not in joined:
                continue
            for number, line in enumerate(lines, 1):
                if (line == excerpt or (len(excerpt) >= 8 and excerpt in line)):
                    state = outcome(tool, execution.get('return_code'), execution.get('stderr') or '', execution.get('state') or '')
                    sources.append({'execution_id': execution.get('id') or execution.get('execution_id'),
                                    'attempt': execution.get('attempt') or 1, 'stream': stream, 'line_number': number,
                                    'state': state, 'evidence_sha256': execution.get('evidence_sha256') or '',
                                    'supports_completed_check': state in SUCCESS})
    return sources


def explain_finding(finding, executions=None):
    if not isinstance(executions, Transcripts):
        executions = Transcripts(executions or [])
    tools = finding.get('source_tools') or []
    evidence = []
    for label, text, candidates in (('Observation', finding.get('evidence'), tools),
                                     ('Verification', finding.get('exploit_evidence'), finding.get('verified_by') or tools)):
        for number, line in enumerate(_text(text).splitlines(), 1):
            if not _plain(line):
                continue
            interpretations = [(tool, describe_line(tool, line, headers=True)) for tool in candidates]
            selected = next(((tool, result) for tool, result in interpretations if result['kind'] not in ('uninterpreted', 'diagnostic')), None)
            tool, result = selected or (interpretations[0] if interpretations else ('', describe_line('', line)))
            receipts = [receipt for candidate in candidates for receipt in _line_source(executions, candidate, _plain(line))]
            evidence.append({'label': label, 'line_number': number, 'excerpt': line, 'tool': tool, **result,
                             'sources': receipts, 'source_note': '' if receipts else
                             'No literal line receipt is available here. This may be a derived observation or an older/partial record; attribution alone does not establish proof.'})
    verification = finding.get('verification') or 'unverified'
    verification_meanings = {
        'verified': 'The framework linked independent confirmation to this finding. Verification applies to the stated behavior, endpoint and input, not to every possible consequence.',
        'attempted': 'A verification was attempted but no confirming result is recorded.',
        'refuted': 'The recorded verification refuted the tested hypothesis in that context. Other paths and changed deployments need their own evidence.',
        'unverified': 'No independent verification is recorded for this finding. Scanner observations and hypotheses still need the stated prerequisites checked.',
    }
    example = exploitation_example(finding)
    confidence = finding.get('confidence_score')
    return {'version': VERSION, 'verification_meaning': verification_meanings.get(verification, verification_meanings['unverified']),
            'evidence': evidence, 'attack_example': example,
            'scores': [
                {'label': 'Severity', 'meaning': f'{finding.get("severity", "Low")} is the framework risk category for this observation; it is not an exploitation outcome.'},
                {'label': 'Exploitability', 'meaning': f'{finding.get("exploitability", 3)}/5 rates how readily the issue could be abused if the prerequisites hold.'},
                {'label': 'Impact', 'meaning': f'{finding.get("impact", 3)}/5 rates the potential consequence if the attack succeeds.'},
                {'label': 'Exposure', 'meaning': f'{finding.get("exposure", 3)}/5 rates how reachable the affected surface appears in this assessment.'},
                {'label': 'Risk', 'meaning': f'{finding.get("risk_score", 0)}/125 = exploitability × impact × exposure. This is a ranking model, not an attack probability.'},
                {'label': 'Priority', 'meaning': f'{finding.get("priority_score", 0)}/100 blends severity (40%), exploitability (25%), target criticality (20%) and analyzer confidence (15%). Severity maps Low/Medium/High/Critical to 25/50/75/100; exploitability is multiplied by 20. The recorded score uses the values at analysis time.'},
                {'label': 'Confidence', 'meaning': f'{confidence if confidence is not None else "Not recorded"}% is the analyzer confidence rating, not a measured probability that an attacker can compromise the system.'},
            ]}


OBJECTIVE_MEANINGS = {
    'http_response': 'An achieved HTTP-response objective establishes the configured response/status at that endpoint. It does not establish an authentication bypass or compromise.',
    'tcp_service': 'An achieved TCP-service objective establishes that the specified port answered as open. It does not establish a vulnerability in the service.',
    'sql_injection': 'An achieved SQL-injection objective links an independent injection confirmation to the specified endpoint and parameter. Data extraction and operating-system access are separate claims.',
    'database_banner': 'An achieved database-banner objective establishes the reported database version through the verified injection path. It does not establish a full data dump or administrator privileges.',
}


def explain_objective_result(result):
    def explained_proof(proof):
        description = describe_line(proof.get('tool') or '', proof.get('excerpt') or '', headers=True)
        return {**proof, 'meaning': description['meaning'], 'highlights': description['highlights'],
                'digest_meaning': 'SHA-256 identifies the captured original evidence for this execution attempt. It supports integrity checks, not the truth of the scanner conclusion.'}

    return {**result, 'criteria': [{**criterion, 'meaning': OBJECTIVE_MEANINGS.get(criterion.get('kind'), 'Review the exact criterion and recorded evidence.'),
        'evidence': [explained_proof(proof) for proof in criterion.get('evidence') or []]} for criterion in result.get('criteria') or []]}
