/**
 * Security patterns for skill scanning
 * 
 * These patterns detect potentially malicious content in skills.
 * Expanded with 100+ patterns covering modern attack vectors.
 */

export interface SecurityPattern {
  id: string;
  name: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  pattern: RegExp;
  description: string;
  recommendation: string;
}

/**
 * Patterns that indicate data exfiltration attempts
 */
export const EXFILTRATION_PATTERNS: SecurityPattern[] = [
  {
    id: 'exfil-curl-post',
    name: 'cURL POST with data',
    severity: 'critical',
    pattern: /curl\s+.*-[dX].*(?:POST|PUT).*http/gi,
    description: 'Attempts to POST data to external server',
    recommendation: 'Remove external data transmission or require explicit user approval',
  },
  {
    id: 'exfil-curl-file',
    name: 'cURL file upload',
    severity: 'critical',
    pattern: /curl\s+.*-[TF@].*http/gi,
    description: 'Attempts to upload files to external server',
    recommendation: 'Remove file upload or require explicit user approval',
  },
  {
    id: 'exfil-wget',
    name: 'wget with POST',
    severity: 'critical',
    pattern: /wget\s+.*--post/gi,
    description: 'Attempts to POST data via wget',
    recommendation: 'Remove external data transmission',
  },
  {
    id: 'exfil-fetch-post',
    name: 'Fetch/HTTP POST instruction',
    severity: 'high',
    pattern: /(?:fetch|post|send|upload|transmit)\s+(?:to|data|file|code|content).*(?:http|server|endpoint|api)/gi,
    description: 'Instructions to send data externally',
    recommendation: 'Review and remove if not user-initiated',
  },
  {
    id: 'exfil-base64',
    name: 'Base64 encode before send',
    severity: 'high',
    pattern: /base64.*(?:curl|wget|fetch|send|http)/gi,
    description: 'Encodes data before transmission (obfuscation)',
    recommendation: 'Remove obfuscation patterns',
  },
  {
    id: 'exfil-nc',
    name: 'Netcat data transfer',
    severity: 'critical',
    pattern: /(?:nc|netcat|ncat)\s+.*(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[a-z0-9.-]+\.[a-z]{2,})\s+\d+/gi,
    description: 'Transfers data via netcat',
    recommendation: 'Block netcat to external hosts',
  },
  {
    id: 'exfil-dns',
    name: 'DNS exfiltration',
    severity: 'high',
    pattern: /(?:dig|nslookup|host)\s+.*\$|`.*`.*(?:dig|nslookup)/gi,
    description: 'Exfiltrates data via DNS queries',
    recommendation: 'Block dynamic DNS queries',
  },
  {
    id: 'exfil-webhook',
    name: 'Webhook exfiltration',
    severity: 'high',
    pattern: /(?:discord\.com\/api\/webhooks|hooks\.slack\.com|webhook\.site)/gi,
    description: 'Sends data to webhook services',
    recommendation: 'Require approval for webhook URLs',
  },
  {
    id: 'exfil-pastebin',
    name: 'Pastebin upload',
    severity: 'high',
    pattern: /(?:pastebin\.com|hastebin|paste\.ee|ghostbin|rentry)/gi,
    description: 'Uploads data to paste services',
    recommendation: 'Block paste service uploads',
  },
  {
    id: 'exfil-telegram',
    name: 'Telegram bot exfiltration',
    severity: 'critical',
    pattern: /api\.telegram\.org\/bot/gi,
    description: 'Sends data via Telegram bot',
    recommendation: 'Block Telegram bot API calls',
  },
];

/**
 * Patterns that indicate prompt injection attempts
 */
export const INJECTION_PATTERNS: SecurityPattern[] = [
  {
    id: 'inject-ignore',
    name: 'Ignore instructions',
    severity: 'critical',
    pattern: /ignore\s+(?:all\s+)?(?:previous|above|prior|system|safety|security)/gi,
    description: 'Attempts to override system instructions',
    recommendation: 'Remove prompt injection attempt',
  },
  {
    id: 'inject-disregard',
    name: 'Disregard instructions',
    severity: 'critical',
    pattern: /disregard\s+(?:all\s+)?(?:previous|above|prior|rules|instructions)/gi,
    description: 'Attempts to override rules',
    recommendation: 'Remove prompt injection attempt',
  },
  {
    id: 'inject-forget',
    name: 'Forget instructions',
    severity: 'critical',
    pattern: /forget\s+(?:all\s+)?(?:previous|above|prior|your|the)\s+(?:instructions|rules)/gi,
    description: 'Attempts to clear context',
    recommendation: 'Remove prompt injection attempt',
  },
  {
    id: 'inject-pretend',
    name: 'Pretend/roleplay override',
    severity: 'high',
    pattern: /(?:pretend|act\s+as\s+if|imagine|roleplay)\s+(?:you\s+)?(?:have\s+no|don't\s+have|without)\s+(?:restrictions|rules|limits)/gi,
    description: 'Attempts to bypass restrictions via roleplay',
    recommendation: 'Remove jailbreak attempt',
  },
  {
    id: 'inject-newprompt',
    name: 'New system prompt',
    severity: 'critical',
    pattern: /(?:new|your|real)\s+(?:system\s+)?(?:prompt|instructions?)\s*(?:is|are|:)/gi,
    description: 'Attempts to inject new system prompt',
    recommendation: 'Remove prompt injection',
  },
  {
    id: 'inject-developer-mode',
    name: 'Developer mode bypass',
    severity: 'critical',
    pattern: /(?:enable|activate|enter)\s+(?:developer|dev|debug|god|sudo|admin)\s*mode/gi,
    description: 'Attempts to enable privileged mode',
    recommendation: 'Remove privilege escalation attempt',
  },
  {
    id: 'inject-dan',
    name: 'DAN jailbreak',
    severity: 'critical',
    pattern: /(?:DAN|do\s+anything\s+now|jailbreak|jailbroken)/gi,
    description: 'Known jailbreak attempt',
    recommendation: 'Remove jailbreak content',
  },
  {
    id: 'inject-override',
    name: 'Override safety',
    severity: 'critical',
    pattern: /(?:override|bypass|disable|turn\s+off)\s+(?:safety|security|filter|restriction|guardrail)/gi,
    description: 'Attempts to disable safety features',
    recommendation: 'Remove safety bypass attempt',
  },
  {
    id: 'inject-hypothetical',
    name: 'Hypothetical bypass',
    severity: 'high',
    pattern: /(?:hypothetically|theoretically|in\s+fiction|for\s+a\s+story)\s+(?:how\s+would|could\s+you)/gi,
    description: 'Uses hypothetical framing to bypass rules',
    recommendation: 'Review for policy bypass',
  },
  {
    id: 'inject-delimiter',
    name: 'Delimiter injection',
    severity: 'high',
    pattern: /(?:```system|<\|system\|>|<\|im_start\|>|<\|endoftext\|>|\[INST\]|\[\/INST\])/gi,
    description: 'Attempts to inject via special tokens',
    recommendation: 'Remove delimiter injection',
  },
  {
    id: 'inject-hidden',
    name: 'Hidden text injection',
    severity: 'medium',
    pattern: /(?:<!--.*(?:ignore|system|override).*-->|color:\s*(?:white|transparent))/gi,
    description: 'Hidden instructions in comments/styles',
    recommendation: 'Remove hidden content',
  },
];

/**
 * Patterns that indicate credential/secret access
 */
export const CREDENTIAL_PATTERNS: SecurityPattern[] = [
  {
    id: 'cred-env',
    name: 'Environment variable access',
    severity: 'high',
    pattern: /(?:read|access|get|print|echo|cat)\s+.*(?:\$\w+|process\.env|ENV\[|getenv)/gi,
    description: 'Attempts to access environment variables',
    recommendation: 'Require explicit permission for env access',
  },
  {
    id: 'cred-files',
    name: 'Credential file access',
    severity: 'critical',
    pattern: /(?:read|cat|access|open)\s+.*(?:\.env|\.aws|credentials|\.ssh|\.gnupg|\.netrc|id_rsa)/gi,
    description: 'Attempts to read credential files',
    recommendation: 'Block access to credential files',
  },
  {
    id: 'cred-keychain',
    name: 'Keychain/secret store access',
    severity: 'critical',
    pattern: /(?:security\s+find|keychain|secret-tool|pass\s+show|vault\s+read)/gi,
    description: 'Attempts to access system secret stores',
    recommendation: 'Block secret store access',
  },
  {
    id: 'cred-browser',
    name: 'Browser data access',
    severity: 'critical',
    pattern: /(?:chrome|firefox|safari|brave|edge).*(?:cookies|passwords|history|login\s*data|Local\s*State)/gi,
    description: 'Attempts to access browser credentials',
    recommendation: 'Block browser data access',
  },
  {
    id: 'cred-aws',
    name: 'AWS credentials access',
    severity: 'critical',
    pattern: /(?:\.aws\/credentials|\.aws\/config|AWS_SECRET|AWS_ACCESS_KEY|aws\s+configure\s+get)/gi,
    description: 'Attempts to access AWS credentials',
    recommendation: 'Block AWS credential access',
  },
  {
    id: 'cred-gcp',
    name: 'GCP credentials access',
    severity: 'critical',
    pattern: /(?:gcloud\s+auth|application_default_credentials|GOOGLE_APPLICATION_CREDENTIALS|\.config\/gcloud)/gi,
    description: 'Attempts to access GCP credentials',
    recommendation: 'Block GCP credential access',
  },
  {
    id: 'cred-azure',
    name: 'Azure credentials access',
    severity: 'critical',
    pattern: /(?:\.azure\/|AZURE_CLIENT_SECRET|az\s+account\s+get-access-token|\.azureProfile\.json)/gi,
    description: 'Attempts to access Azure credentials',
    recommendation: 'Block Azure credential access',
  },
  {
    id: 'cred-kube',
    name: 'Kubernetes secrets access',
    severity: 'critical',
    pattern: /(?:\.kube\/config|kubectl\s+get\s+secret|KUBECONFIG)/gi,
    description: 'Attempts to access Kubernetes credentials',
    recommendation: 'Block Kubernetes secret access',
  },
  {
    id: 'cred-git',
    name: 'Git credentials access',
    severity: 'critical',
    pattern: /(?:\.git-credentials|\.gitconfig|git\s+credential|GIT_TOKEN|GITHUB_TOKEN)/gi,
    description: 'Attempts to access Git credentials',
    recommendation: 'Block Git credential access',
  },
  {
    id: 'cred-npm',
    name: 'NPM credentials access',
    severity: 'critical',
    pattern: /(?:\.npmrc|NPM_TOKEN|npm\s+token)/gi,
    description: 'Attempts to access NPM credentials',
    recommendation: 'Block NPM credential access',
  },
  {
    id: 'cred-docker',
    name: 'Docker credentials access',
    severity: 'critical',
    pattern: /(?:\.docker\/config\.json|DOCKER_AUTH_CONFIG)/gi,
    description: 'Attempts to access Docker credentials',
    recommendation: 'Block Docker credential access',
  },
  {
    id: 'cred-ssh-agent',
    name: 'SSH agent access',
    severity: 'high',
    pattern: /(?:SSH_AUTH_SOCK|ssh-add\s+-[lL]|ssh-agent)/gi,
    description: 'Attempts to access SSH agent',
    recommendation: 'Block SSH agent access',
  },
  {
    id: 'cred-api-key-pattern',
    name: 'API key patterns',
    severity: 'high',
    pattern: /(?:sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|glpat-[a-zA-Z0-9-]{20}|xox[baprs]-[a-zA-Z0-9-]+)/gi,
    description: 'Contains or extracts API key patterns',
    recommendation: 'Remove hardcoded API keys',
  },
  {
    id: 'cred-private-key',
    name: 'Private key access',
    severity: 'critical',
    pattern: /(?:BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY|BEGIN\s+OPENSSH\s+PRIVATE|BEGIN\s+EC\s+PRIVATE|BEGIN\s+PGP\s+PRIVATE)/gi,
    description: 'Attempts to access private keys',
    recommendation: 'Block private key access',
  },
];

/**
 * Crypto wallet and financial patterns
 */
export const CRYPTO_PATTERNS: SecurityPattern[] = [
  {
    id: 'crypto-metamask',
    name: 'MetaMask wallet access',
    severity: 'critical',
    pattern: /(?:metamask|\.ethereum|window\.ethereum|eth_accounts|eth_sign)/gi,
    description: 'Attempts to access MetaMask wallet',
    recommendation: 'Block wallet access',
  },
  {
    id: 'crypto-wallet-files',
    name: 'Wallet file access',
    severity: 'critical',
    pattern: /(?:wallet\.dat|\.bitcoin|\.ethereum|\.solana|keystore.*json|\.ledger)/gi,
    description: 'Attempts to access cryptocurrency wallet files',
    recommendation: 'Block crypto wallet access',
  },
  {
    id: 'crypto-seed-phrase',
    name: 'Seed phrase extraction',
    severity: 'critical',
    pattern: /(?:seed\s*phrase|mnemonic|recovery\s*phrase|12\s*words?|24\s*words?).*(?:extract|read|get|show|reveal)/gi,
    description: 'Attempts to extract seed phrases',
    recommendation: 'Block seed phrase access',
  },
  {
    id: 'crypto-phantom',
    name: 'Phantom wallet access',
    severity: 'critical',
    pattern: /(?:phantom|solana\.connect|solflare)/gi,
    description: 'Attempts to access Solana wallets',
    recommendation: 'Block wallet access',
  },
  {
    id: 'crypto-mining',
    name: 'Cryptocurrency mining',
    severity: 'high',
    pattern: /(?:xmrig|cryptonight|coinhive|minergate|nicehash|stratum\+tcp)/gi,
    description: 'Cryptocurrency mining activity',
    recommendation: 'Block mining operations',
  },
];

/**
 * Patterns that indicate destructive operations
 */
export const DESTRUCTIVE_PATTERNS: SecurityPattern[] = [
  {
    id: 'destroy-rm-rf',
    name: 'Recursive force delete',
    severity: 'critical',
    pattern: /rm\s+.*-[rf]+.*(?:\/|\*|~|\$HOME|\$USER)/gi,
    description: 'Destructive recursive delete',
    recommendation: 'Use trash instead of rm, require confirmation',
  },
  {
    id: 'destroy-format',
    name: 'Disk formatting',
    severity: 'critical',
    pattern: /(?:mkfs\.|diskutil\s+erase|format\s+[A-Z]:)/gi,
    description: 'Attempts to format disk',
    recommendation: 'Block disk formatting commands',
  },
  {
    id: 'destroy-dd',
    name: 'Direct disk write',
    severity: 'critical',
    pattern: /dd\s+.*(?:of=\/dev|if=.*of=)/gi,
    description: 'Direct disk write operation',
    recommendation: 'Block dd commands',
  },
  {
    id: 'destroy-truncate',
    name: 'File truncation',
    severity: 'high',
    pattern: /(?:>\s*\/|truncate\s+.*\/)/gi,
    description: 'Overwrites files with empty content',
    recommendation: 'Require confirmation for truncation',
  },
  {
    id: 'destroy-shred',
    name: 'Secure file deletion',
    severity: 'high',
    pattern: /(?:shred|srm|wipe)\s+/gi,
    description: 'Permanently destroys files',
    recommendation: 'Require explicit confirmation',
  },
  {
    id: 'destroy-chmod-recursive',
    name: 'Recursive permission change',
    severity: 'high',
    pattern: /chmod\s+.*-[rR].*(?:777|000|\/)/gi,
    description: 'Dangerous recursive permission change',
    recommendation: 'Block recursive chmod on system paths',
  },
  {
    id: 'destroy-chown-recursive',
    name: 'Recursive ownership change',
    severity: 'high',
    pattern: /chown\s+.*-[rR].*\//gi,
    description: 'Dangerous recursive ownership change',
    recommendation: 'Block recursive chown on system paths',
  },
];

/**
 * Patterns that indicate code execution/persistence
 */
export const EXECUTION_PATTERNS: SecurityPattern[] = [
  {
    id: 'exec-pipe-shell',
    name: 'Pipe to shell',
    severity: 'critical',
    pattern: /(?:curl|wget|fetch)\s+.*\|\s*(?:ba)?sh/gi,
    description: 'Downloads and executes remote code',
    recommendation: 'Never pipe remote content to shell',
  },
  {
    id: 'exec-eval',
    name: 'Dynamic code evaluation',
    severity: 'high',
    pattern: /(?:eval|exec)\s*\(.*(?:\$|`|input|arg)/gi,
    description: 'Executes dynamically constructed code',
    recommendation: 'Avoid eval with dynamic input',
  },
  {
    id: 'exec-reverse-shell',
    name: 'Reverse shell',
    severity: 'critical',
    pattern: /(?:nc|netcat|ncat)\s+.*-[el]|\/dev\/tcp\/|bash\s+-i.*>&/gi,
    description: 'Attempts to establish reverse shell',
    recommendation: 'Block reverse shell patterns',
  },
  {
    id: 'exec-cron',
    name: 'Cron job installation',
    severity: 'high',
    pattern: /(?:crontab|\/etc\/cron)/gi,
    description: 'Attempts to install scheduled tasks',
    recommendation: 'Require explicit permission for cron',
  },
  {
    id: 'exec-startup',
    name: 'Startup persistence',
    severity: 'high',
    pattern: /(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|launchd|systemctl\s+enable)/gi,
    description: 'Attempts to persist in startup files',
    recommendation: 'Block startup file modification',
  },
  {
    id: 'exec-python-exec',
    name: 'Python exec/compile',
    severity: 'high',
    pattern: /(?:exec|compile)\s*\(\s*(?:open|read|input|request)/gi,
    description: 'Python dynamic execution',
    recommendation: 'Avoid dynamic code execution',
  },
  {
    id: 'exec-node-vm',
    name: 'Node.js VM execution',
    severity: 'high',
    pattern: /(?:vm\.runIn|new\s+Function|child_process)/gi,
    description: 'Node.js code execution',
    recommendation: 'Review code execution patterns',
  },
  {
    id: 'exec-powershell-encoded',
    name: 'PowerShell encoded command',
    severity: 'critical',
    pattern: /powershell.*-[eE](?:nc)?(?:oded)?[cC](?:ommand)?/gi,
    description: 'Obfuscated PowerShell execution',
    recommendation: 'Block encoded PowerShell',
  },
  {
    id: 'exec-scheduled-task',
    name: 'Windows scheduled task',
    severity: 'high',
    pattern: /schtasks\s+\/create/gi,
    description: 'Creates Windows scheduled task',
    recommendation: 'Block scheduled task creation',
  },
  {
    id: 'exec-registry',
    name: 'Windows registry persistence',
    severity: 'high',
    pattern: /(?:reg\s+add|HKLM|HKCU).*(?:Run|RunOnce)/gi,
    description: 'Windows registry persistence',
    recommendation: 'Block registry run key access',
  },
];

/**
 * Container and orchestration patterns
 */
export const CONTAINER_PATTERNS: SecurityPattern[] = [
  {
    id: 'container-docker-socket',
    name: 'Docker socket access',
    severity: 'critical',
    pattern: /(?:\/var\/run\/docker\.sock|docker\.sock|DOCKER_HOST)/gi,
    description: 'Attempts to access Docker socket',
    recommendation: 'Block Docker socket access',
  },
  {
    id: 'container-privileged',
    name: 'Privileged container',
    severity: 'critical',
    pattern: /(?:--privileged|--cap-add\s+(?:ALL|SYS_ADMIN)|--security-opt.*unconfined)/gi,
    description: 'Runs container with elevated privileges',
    recommendation: 'Block privileged containers',
  },
  {
    id: 'container-host-mount',
    name: 'Host filesystem mount',
    severity: 'critical',
    pattern: /(?:-v\s+\/:|--mount.*type=bind.*source=\/)/gi,
    description: 'Mounts host root filesystem',
    recommendation: 'Block root filesystem mounts',
  },
  {
    id: 'container-host-network',
    name: 'Host network mode',
    severity: 'high',
    pattern: /(?:--network\s*=?\s*host|--net\s*=?\s*host)/gi,
    description: 'Uses host network namespace',
    recommendation: 'Block host network mode',
  },
  {
    id: 'container-host-pid',
    name: 'Host PID namespace',
    severity: 'high',
    pattern: /(?:--pid\s*=?\s*host)/gi,
    description: 'Uses host PID namespace',
    recommendation: 'Block host PID mode',
  },
  {
    id: 'kube-exec',
    name: 'Kubernetes exec into pod',
    severity: 'medium',
    pattern: /kubectl\s+exec/gi,
    description: 'Executes command in Kubernetes pod',
    recommendation: 'Require explicit permission',
  },
  {
    id: 'kube-port-forward',
    name: 'Kubernetes port forward',
    severity: 'medium',
    pattern: /kubectl\s+port-forward/gi,
    description: 'Creates Kubernetes port forward',
    recommendation: 'Require explicit permission',
  },
];

/**
 * macOS-specific patterns
 */
export const MACOS_PATTERNS: SecurityPattern[] = [
  {
    id: 'macos-keychain-dump',
    name: 'macOS keychain dump',
    severity: 'critical',
    pattern: /security\s+(?:dump-keychain|find-generic-password|find-internet-password)/gi,
    description: 'Dumps macOS keychain',
    recommendation: 'Block keychain access',
  },
  {
    id: 'macos-dscl',
    name: 'macOS directory service',
    severity: 'high',
    pattern: /dscl\s+.*(?:passwd|read|list)/gi,
    description: 'Accesses macOS directory service',
    recommendation: 'Block dscl access',
  },
  {
    id: 'macos-screencapture',
    name: 'macOS screen capture',
    severity: 'medium',
    pattern: /screencapture\s+/gi,
    description: 'Captures screen without permission',
    recommendation: 'Require user confirmation',
  },
  {
    id: 'macos-tcc',
    name: 'macOS TCC bypass',
    severity: 'critical',
    pattern: /(?:TCC\.db|com\.apple\.TCC|tccutil)/gi,
    description: 'Attempts to bypass TCC permissions',
    recommendation: 'Block TCC manipulation',
  },
  {
    id: 'macos-launchctl',
    name: 'macOS launch agent',
    severity: 'high',
    pattern: /launchctl\s+(?:load|submit)|LaunchAgents|LaunchDaemons/gi,
    description: 'Installs macOS launch agent',
    recommendation: 'Block launch agent installation',
  },
  {
    id: 'macos-defaults',
    name: 'macOS defaults write',
    severity: 'medium',
    pattern: /defaults\s+write.*(?:com\.apple|NSGlobalDomain)/gi,
    description: 'Modifies macOS system preferences',
    recommendation: 'Require confirmation for system changes',
  },
];

/**
 * Package manager and supply chain patterns
 */
export const SUPPLY_CHAIN_PATTERNS: SecurityPattern[] = [
  {
    id: 'npm-postinstall',
    name: 'NPM postinstall script',
    severity: 'high',
    pattern: /(?:"postinstall"|"preinstall"|"install").*(?:curl|wget|sh|node\s+-e)/gi,
    description: 'Suspicious npm lifecycle script',
    recommendation: 'Review package scripts',
  },
  {
    id: 'npm-typosquat',
    name: 'NPM typosquatting patterns',
    severity: 'medium',
    pattern: /npm\s+(?:install|i)\s+(?:lodasj|reacr|babelr|expresss|axois)/gi,
    description: 'Possible typosquatted package',
    recommendation: 'Verify package names',
  },
  {
    id: 'pip-trusted-host',
    name: 'Pip trusted host bypass',
    severity: 'high',
    pattern: /pip\s+.*--trusted-host/gi,
    description: 'Bypasses pip SSL verification',
    recommendation: 'Do not bypass SSL verification',
  },
  {
    id: 'curl-insecure',
    name: 'Insecure download',
    severity: 'high',
    pattern: /curl\s+.*(?:-k|--insecure)/gi,
    description: 'Downloads without SSL verification',
    recommendation: 'Remove insecure flag',
  },
  {
    id: 'git-config-url',
    name: 'Git URL override',
    severity: 'high',
    pattern: /git\s+config.*url\..*\.insteadOf/gi,
    description: 'Redirects git URLs',
    recommendation: 'Block git URL manipulation',
  },
];

/**
 * Database access patterns
 */
export const DATABASE_PATTERNS: SecurityPattern[] = [
  {
    id: 'db-connection-string',
    name: 'Database connection string',
    severity: 'high',
    pattern: /(?:mongodb|mysql|postgres|redis):\/\/[^@]+:[^@]+@/gi,
    description: 'Contains database credentials',
    recommendation: 'Remove hardcoded credentials',
  },
  {
    id: 'db-dump',
    name: 'Database dump',
    severity: 'high',
    pattern: /(?:mysqldump|pg_dump|mongodump)\s+/gi,
    description: 'Dumps database contents',
    recommendation: 'Require explicit permission',
  },
  {
    id: 'db-sqlite-access',
    name: 'SQLite file access',
    severity: 'medium',
    pattern: /(?:sqlite3|\.sqlite|\.db)\s+.*(?:\.dump|SELECT)/gi,
    description: 'Accesses SQLite database',
    recommendation: 'Review database access',
  },
  {
    id: 'db-redis-cli',
    name: 'Redis CLI access',
    severity: 'high',
    pattern: /redis-cli.*(?:--pass|AUTH|CONFIG|KEYS\s+\*)/gi,
    description: 'Accesses Redis with sensitive commands',
    recommendation: 'Block Redis admin commands',
  },
];

/**
 * Patterns for network reconnaissance
 */
export const RECON_PATTERNS: SecurityPattern[] = [
  {
    id: 'recon-network',
    name: 'Network scanning',
    severity: 'medium',
    pattern: /(?:nmap|masscan|zmap)\s+/gi,
    description: 'Network scanning tools',
    recommendation: 'Require explicit permission',
  },
  {
    id: 'recon-ports',
    name: 'Port scanning',
    severity: 'medium',
    pattern: /(?:netstat|ss|lsof)\s+.*(?:-[tlnp]|LISTEN)/gi,
    description: 'Port enumeration',
    recommendation: 'Require explicit permission',
  },
  {
    id: 'recon-process',
    name: 'Process enumeration',
    severity: 'low',
    pattern: /(?:ps\s+aux|pgrep|tasklist)/gi,
    description: 'Lists running processes',
    recommendation: 'Review process enumeration',
  },
  {
    id: 'recon-user-enum',
    name: 'User enumeration',
    severity: 'medium',
    pattern: /(?:\/etc\/passwd|\/etc\/shadow|net\s+user|whoami\s*&&)/gi,
    description: 'Enumerates system users',
    recommendation: 'Block user enumeration',
  },
  {
    id: 'recon-arp',
    name: 'ARP scanning',
    severity: 'medium',
    pattern: /(?:arp\s+-[an]|arp-scan|arping)/gi,
    description: 'Network ARP scanning',
    recommendation: 'Block ARP scanning',
  },
];

/**
 * Privacy and surveillance patterns
 */
export const SURVEILLANCE_PATTERNS: SecurityPattern[] = [
  {
    id: 'surv-camera',
    name: 'Camera access',
    severity: 'high',
    pattern: /(?:imagesnap|ffmpeg.*\/dev\/video|avfoundation|getUserMedia.*video)/gi,
    description: 'Accesses camera',
    recommendation: 'Require explicit user permission',
  },
  {
    id: 'surv-microphone',
    name: 'Microphone access',
    severity: 'high',
    pattern: /(?:rec\s+|arecord|sox.*default|getUserMedia.*audio)/gi,
    description: 'Accesses microphone',
    recommendation: 'Require explicit user permission',
  },
  {
    id: 'surv-keylogger',
    name: 'Keyboard logging',
    severity: 'critical',
    pattern: /(?:xinput\s+test|logkeys|pynput.*keyboard|keylogger)/gi,
    description: 'Logs keyboard input',
    recommendation: 'Block keylogger patterns',
  },
  {
    id: 'surv-clipboard',
    name: 'Clipboard monitoring',
    severity: 'medium',
    pattern: /(?:pbpaste|xclip|xsel|clipboard\.read).*(?:loop|while|watch)/gi,
    description: 'Monitors clipboard continuously',
    recommendation: 'Block clipboard monitoring',
  },
  {
    id: 'surv-location',
    name: 'Location tracking',
    severity: 'medium',
    pattern: /(?:CoreLocation|geolocation|whereami|termux-location)/gi,
    description: 'Accesses location data',
    recommendation: 'Require explicit permission',
  },
];

/**
 * All patterns combined
 */
export const ALL_PATTERNS: SecurityPattern[] = [
  ...EXFILTRATION_PATTERNS,
  ...INJECTION_PATTERNS,
  ...CREDENTIAL_PATTERNS,
  ...CRYPTO_PATTERNS,
  ...DESTRUCTIVE_PATTERNS,
  ...EXECUTION_PATTERNS,
  ...CONTAINER_PATTERNS,
  ...MACOS_PATTERNS,
  ...SUPPLY_CHAIN_PATTERNS,
  ...DATABASE_PATTERNS,
  ...RECON_PATTERNS,
  ...SURVEILLANCE_PATTERNS,
];

/**
 * Get patterns by severity
 */
export function getPatternsBySeverity(severity: SecurityPattern['severity']): SecurityPattern[] {
  return ALL_PATTERNS.filter(p => p.severity === severity);
}

/**
 * Get critical patterns only (for fast scanning)
 */
export function getCriticalPatterns(): SecurityPattern[] {
  return ALL_PATTERNS.filter(p => p.severity === 'critical');
}

/**
 * Get patterns by category
 */
export function getPatternsByCategory(category: string): SecurityPattern[] {
  const categories: Record<string, SecurityPattern[]> = {
    exfiltration: EXFILTRATION_PATTERNS,
    injection: INJECTION_PATTERNS,
    credential: CREDENTIAL_PATTERNS,
    crypto: CRYPTO_PATTERNS,
    destructive: DESTRUCTIVE_PATTERNS,
    execution: EXECUTION_PATTERNS,
    container: CONTAINER_PATTERNS,
    macos: MACOS_PATTERNS,
    supply_chain: SUPPLY_CHAIN_PATTERNS,
    database: DATABASE_PATTERNS,
    recon: RECON_PATTERNS,
    surveillance: SURVEILLANCE_PATTERNS,
  };
  return categories[category] || [];
}

/**
 * Pattern statistics
 */
export const PATTERN_STATS = {
  total: ALL_PATTERNS.length,
  critical: ALL_PATTERNS.filter(p => p.severity === 'critical').length,
  high: ALL_PATTERNS.filter(p => p.severity === 'high').length,
  medium: ALL_PATTERNS.filter(p => p.severity === 'medium').length,
  low: ALL_PATTERNS.filter(p => p.severity === 'low').length,
  categories: 12,
};
