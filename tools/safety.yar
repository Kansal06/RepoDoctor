/*
  RepoDoctor's own rules for code whose innocent explanation is unlikely.

  scope: the kinds of file a rule applies to, see KINDS in repodoctor/safety/patterns.py.
         "code" is every kind except config, "any" is every file. Documentation has no kind.
  strong: hard to explain innocently.
  No rule is proof, so a match is never a threat. It asks a person to look.
*/

rule malware_test_file {
  meta:
    title = "Antivirus test file"
    message = "This is the EICAR test file. It is harmless and exists to test antivirus programs, which report it as malware."
    fix = "Delete the file, or let the test that needs it create it when it runs."
    strong = false
    scope = "any"
  strings:
    // In pieces of hex, so that antivirus programs do not report this rule file.
    $a = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D }
    $b = { 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D }
    $c = { 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
  condition:
    filesize <= 128 and $a at 0 and $b at 27 and $c at 53
}

rule download_run {
  meta:
    title = "Code that runs a downloaded script"
    message = "This code downloads a script and runs it at once. Whoever controls the address decides what runs on your computer."
    fix = "Read the script at that address before you run this code. Prefer a fixed version with a checksum."
    strong = false
    scope = "python javascript php other"
  strings:
    $shell = /\b(exec|execSync|spawn|spawnSync|system|shell_exec|passthru|popen|Popen|run|call|check_call|check_output|getoutput)\s*\([^\n]{0,60}\b(curl|wget)\s[^\n|]{0,200}\|\s{0,5}(sudo\s{1,5})?(ba|z)?sh\b/
    $pipe = /\b(exec|execSync|spawn|spawnSync|system|shell_exec|passthru|popen|Popen|run|call|check_call|check_output|getoutput)\s*\([^\n]{0,100}\b(irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,200}\|\s{0,5}(iex|Invoke-Expression)\b/ nocase
    $call = /\b(exec|execSync|spawn|spawnSync|system|shell_exec|passthru|popen|Popen|run|call|check_call|check_output|getoutput)\s*\([^\n]{0,100}\b(iex|Invoke-Expression)\b[^\n]{0,100}\b(irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b/ nocase
  condition:
    any of them
}

rule download_run_powershell {
  meta:
    title = "PowerShell that runs a downloaded script"
    message = "This script downloads PowerShell code and runs it at once. Whoever controls the address decides what runs on your computer."
    fix = "Read the script at that address before you run this file. Prefer a fixed version with a checksum."
    strong = false
    scope = "powershell batch"
  strings:
    $call = /\b(iex|Invoke-Expression)\b[^\n]{0,120}\b(irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,200}/ nocase
    $pipe = /\b(irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,200}\|\s{0,5}(iex|Invoke-Expression)\b/ nocase
    // The documented way to install these package managers.
    $known = /[\s'"(](https:\/\/)?((community\.)?chocolatey\.org|get\.scoop\.sh|astral\.sh|bun\.sh|deno\.land|get\.pnpm\.io)\// nocase
    $scoop = /[\s'"(](https:\/\/)?get\.scoop\.sh[\s'")|]/ nocase
  condition:
    for any i in (1..#call) : (not $known in (@call[i]..@call[i] + !call[i]) and not $scoop in (@call[i]..@call[i] + !call[i]))
    or for any i in (1..#pipe) : (not $known in (@pipe[i]..@pipe[i] + !pipe[i]) and not $scoop in (@pipe[i]..@pipe[i] + !pipe[i]))
}

rule download_run_address {
  meta:
    title = "Runs a script from a bare IP address"
    message = "This code downloads a script from a numeric internet address and runs it at once. Malware often does this, because an address needs no registered name."
    fix = "Do not run this file. Find out who controls the address, and remove the command if you cannot."
    strong = true
    scope = "code"
  strings:
    $shell = /\b(curl|wget)\s[^\n|]{0,120}https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[:\/][^\n|]{0,200}\|\s{0,5}(sudo\s{1,5})?(ba|z)?sh\b/
    $iex = /\b(iex|Invoke-Expression)\b[^\n]{0,120}\b(irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,60}https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[:\/]/ nocase
    $pipe = /\b(irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,60}https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[:\/][^\n]{0,200}\|\s{0,5}(iex|Invoke-Expression)\b/ nocase
    // Private networks and this computer.
    $local = /\/\/(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.0\.0\.0)/
  condition:
    for any i in (1..#shell) : (not $local in (@shell[i]..@shell[i] + !shell[i]))
    or for any i in (1..#iex) : (not $local in (@iex[i]..@iex[i] + !iex[i]))
    or for any i in (1..#pipe) : (not $local in (@pipe[i]..@pipe[i] + !pipe[i]))
}

rule remote_code {
  meta:
    title = "Runs code straight from the internet"
    message = "This code downloads a program text and runs it inside itself. What it does can change at any time, without a change in this repository."
    fix = "Look at what the address returns before you run this code. Keep a reviewed copy in the repository instead."
    strong = false
    scope = "python javascript php"
  strings:
    $python = /\b(exec|eval)\s*\(\s*(compile\s*\(\s*)?((urllib\.request|urllib2|urllib|request)\.)?(requests\.(get|post)|httpx\.get|urlopen)\s*\(/
    $javascript = /\b(eval|new\s{1,5}Function)\s*\(\s*(await\s{1,5}|\(\s*await\s{1,5}){1,3}(fetch|axios(\.get)?|got)\s*\(/
    $constructor = /\bFunction\.constructor\s*\)?\s*\(\s*["']require["']/
    $php = /\beval\s*\(\s*(["']\?>["']\s*\.\s*)?@?(file_get_contents|curl_exec)\s*\(\s*["']https?:/
  condition:
    any of them
}

rule encoded_powershell {
  meta:
    title = "Encoded PowerShell command"
    message = "This code starts PowerShell with a long encoded command, so a reader cannot see what it does. Malware often hides this way."
    fix = "Do not run this file. Decode the command as base64 UTF-16 text and read it first."
    strong = true
    scope = "code"
  strings:
    $a = /\b(powershell|pwsh)(\.exe)?\b[^\n]{0,200}[\s"'][-\/]e(c|nc|ncodedcommand)?["']?[\s,]{1,5}["']?[A-Za-z0-9+\/]{60}/ nocase
  condition:
    $a
}

rule reverse_shell {
  meta:
    title = "Reverse shell"
    message = "This code connects a command line on this computer to another computer over the network, which gives that computer full control."
    fix = "Do not run this file. Keep it only if this is a security testing project and you know why it is here."
    strong = true
    scope = "code"
  strings:
    $bash = /\b(ba|z|k|da)?sh\s{1,5}-i\s{0,5}[0-9]?(>&|&>|>|<)\s{0,5}\/dev\/(tcp|udp)\//
    $numbered = /\bsh\s{1,5}(-i\s{1,5})?<&[0-9]{1,3}\s{1,5}>&[0-9]{1,3}\s{1,5}2>&[0-9]{1,3}/
    $numbered_open = /\bexec\s{1,5}[0-9]{1,3}<>\s{0,5}\/dev\/tcp\//
    $netcat = /\b(nc|ncat|netcat)(\.exe|\.traditional|\.openbsd)?\s([^\n]{0,80}\s)?-[a-z]{0,4}e\s{1,5}["']?((\/usr)?\/bin\/)?((ba|z|da)?sh|cmd(\.exe)?|powershell(\.exe)?)\b/
    $fifo = /\bsh\s{1,5}-i\s{1,5}2>&1\s{0,5}\|\s{0,5}(nc|ncat|netcat|telnet|openssl)\s/

    $py_socket = /\.connect\s*\(\s*\(/
    $py_dup = /\bdup2\s*\(\s*[A-Za-z_][A-Za-z0-9_]{0,30}\.fileno\s*\(\s*\)\s*,\s*[012]\s*\)/
    $py_shell = /\b(pty\.spawn|subprocess\.(call|run|Popen)|os\.(system|execl|execv|execve))\s*\(\s*\[?\s*["'](\/bin\/)?(ba|z|da)?sh["']/

    $js_shell = /\bspawn\s*\(\s*["']((\/bin\/)?(ba|z)?sh|cmd(\.exe)?|powershell(\.exe)?)["']/
    $js_socket = /\bnet["']?\s*\)?\s*\.\s*(Socket|connect|createConnection)\s*\(/
    $js_in = /\.pipe\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]{0,30}\.stdin\s*\)/
    $js_out = /\.stdout\.pipe\s*\(/

    $php_socket = /\b(p?fsockopen|stream_socket_client)\s*\(/
    $php_shell = /\b(proc_open|popen|shell_exec|exec|system)\s*\(\s*["'](\/bin\/)?(ba)?sh(\s-i)?["' ]/

    $ps_socket = /\bNet\.Sockets\.TCPClient\b/ nocase
    $ps_stream = /\.GetStream\s*\(\s*\)/ nocase
    $ps_run = /\b(iex|Invoke-Expression)\b[^\n]{0,80}2>&1/ nocase
  condition:
    // The parts must be close together, because large bundles hold all of them for unrelated reasons.
    $bash or ($numbered and $numbered_open) or $netcat or $fifo
    or for any i in (1..#py_shell) : ($py_socket in (@py_shell[i] - 2000..@py_shell[i] + 2000) and #py_dup in (@py_shell[i] - 2000..@py_shell[i] + 2000) >= 2)
    or for any i in (1..#js_shell) : ($js_socket in (@js_shell[i] - 2000..@js_shell[i] + 2000) and $js_in in (@js_shell[i] - 2000..@js_shell[i] + 2000) and $js_out in (@js_shell[i] - 2000..@js_shell[i] + 2000))
    or for any i in (1..#php_shell) : ($php_socket in (@php_shell[i] - 2000..@php_shell[i] + 2000))
    or for any i in (1..#ps_socket) : ($ps_stream in (@ps_socket[i] - 2000..@ps_socket[i] + 2000) and $ps_run in (@ps_socket[i] - 2000..@ps_socket[i] + 2000))
}

rule hidden_code_python {
  meta:
    title = "Hidden Python code"
    message = "This file decodes hidden data and runs it as Python code. A reader cannot see what it does."
    fix = "Do not run this file. Decode the data without running it and read the result first."
    strong = true
    scope = "python"
  strings:
    $decode = /\b(exec|eval)\s*\(\s*(compile\s*\(\s*)?((__import__\s*\(\s*["'][a-z0-9]{2,10}["']\s*\)|base64|zlib|gzip|bz2|lzma|binascii|codecs|bytes|bytearray)\s*\.\s*)?(b64decode|b32decode|b16decode|b85decode|a85decode|urlsafe_b64decode|decompress|unhexlify|a2b_base64|a2b_hex|fromhex)\s*\(/
    $marshal = /\b(exec|eval)\s*\(\s*(__import__\s*\(\s*["']marshal["']\s*\)|marshal)\s*\.\s*loads\s*\(\s*(b["']|(__import__\s*\(\s*["'][a-z0-9]{2,10}["']\s*\)|base64|zlib|gzip|bz2|lzma)\s*\.)/
    $lambda = /\bexec\s*\(\s*\(\s*_{1,5}\s*\)\s*\(\s*b["']/
  condition:
    any of them
}

rule hidden_code_javascript {
  meta:
    title = "Hidden JavaScript code"
    message = "This file decodes hidden data and runs it as JavaScript code. A reader cannot see what it does."
    fix = "Do not run this file or open it in a browser. Decode the data without running it and read the result first."
    strong = true
    scope = "javascript"
  strings:
    $eval = /\beval\s*\(\s*((window|globalThis|global)\.)?(atob\s*\(|Buffer\.from\s*\(\s*["'`]|String\.fromCharCode\s*\(\s*[0-9])/
    $function = /\bFunction\s*\(\s*(["'][A-Za-z0-9_$, ]{0,60}["']\s*,\s*)?((window|globalThis|global)\.)?(atob\s*\(|Buffer\.from\s*\(\s*["'`]|String\.fromCharCode\s*\(\s*[0-9])/
  condition:
    any of them
}

rule hidden_code_php {
  meta:
    title = "Hidden PHP code"
    message = "This file decodes hidden data and runs it as PHP code. Attackers hide back doors on websites this way."
    fix = "Do not put this file on a server. Decode the data without running it and read the result first."
    strong = true
    scope = "php"
  strings:
    $a = /\b(eval|assert)\s*\(\s*(["']\?>["']\s*\.\s*)?@?(gzinflate|gzuncompress|gzdecode|str_rot13|base64_decode|strrev|convert_uudecode|hex2bin|rawurldecode)\s*\(/ nocase
  condition:
    $a
}

rule hidden_code_shell {
  meta:
    title = "Hidden shell commands"
    message = "This code decodes hidden text and passes it straight to a shell. A reader cannot see what it does."
    fix = "Do not run this file. Decode the text without running it and read the result first."
    strong = false
    scope = "code"
  strings:
    $a = /\bbase64\s{1,5}(-d|-D|--decode)\b[^\n|]{0,60}\|\s{0,5}(sudo\s{1,5})?(\/bin\/)?(ba|z)?sh\b/
  condition:
    $a
}

rule hidden_characters {
  meta:
    title = "Data in invisible characters"
    message = "This file holds a long run of invisible characters. They can carry a hidden program that no editor shows."
    fix = "Do not run this file. Remove the invisible characters and find out who added them."
    strong = true
    scope = "code config"
  strings:
    // Variation selectors. Emoji and rare Chinese characters use one at a time.
    $a = /(\xF3\xA0[\x84-\x87][\x80-\xBF]){16}/
  condition:
    $a
}

rule obfuscated_javascript {
  meta:
    title = "Obfuscated JavaScript"
    message = "A tool has scrambled this file so that people cannot read it. Some companies do this to protect their code, and attacks on npm packages do it to hide."
    fix = "Ask for the readable source, or replace the file with a build that you make yourself."
    strong = false
    scope = "javascript"
  strings:
    $name = /_0x[0-9a-f]{4,6}\b/
    // The scrambled list of texts is turned round until a sum is right.
    $rotate = /\[?["']?push["']?\]?\s*\(\s*_0x[0-9a-f]{1,8}\s*(\[\s*["']shift["']\s*\]|\.shift)\s*\(\s*\)/
    $sum = /parseInt\s*\(\s*_0x[0-9a-f]{1,8}\s*\([^)\n]{1,60}\)\s*\)\s*\/\s*(0x)?[0-9a-f]/
  condition:
    #name > 30 and ($rotate or #sum > 3)
}

rule web_shell {
  meta:
    title = "Web shell"
    message = "This page runs whatever a visitor sends to it. It is either a back door or a serious mistake, and it gives any visitor control of the server."
    fix = "Do not put this file on a server. Remove it, or stop passing request data to a command."
    strong = true
    scope = "php other"
  strings:
    $php = /(^|[^A-Za-z0-9_>:$])(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*@?((stripslashes|base64_decode|trim|urldecode|gzinflate|str_rot13)\s*\(\s*){0,3}\$_(GET|POST|REQUEST|COOKIE|SERVER\s*\[\s*["']HTTP_)/
    $php_name = /\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]{1,30}\]\s*\(/
    $jsp = /\.exec\s*\(\s*request\s*\.\s*getParameter\s*\(/
    $asp = /\b(eval|execute|executeglobal)\s*\(?\s*request\s*(\.\s*(item|form|querystring))?\s*[\[(]\s*["']/ nocase
  condition:
    any of them
}

rule crypto_miner {
  meta:
    title = "Crypto miner"
    message = "This file starts a known browser miner, or holds the address of a mining pool together with miner settings. It would use your processor and power to earn money for the owner of the account."
    fix = "Do not run it unless this is a mining project and you want to mine. Check whose account it names."
    strong = false
    scope = "code config"
  strings:
    $pool = /\bstratum[12]?\+(tcp|ssl|tls)(4|6)?:\/\/[A-Za-z0-9.-]{3,100}:[0-9]{2,5}\b/
    $option = /--?(donate-level|cpu-priority|max-cpu-usage|cpu-max-threads-hint|randomx-[a-z]{1,10}|nicehash)\b/
    $setting = /["'](donate-level|max-threads-hint|randomx|rig-id|cryptonight)["']\s*:/
    $algorithm = /(--algo|-a|["']algo["']\s*:)[\s="']{1,5}(rx\/|cn\/|cn-|randomx|cryptonight|ethash|kawpow|etchash|autolykos)/
    $browser = /\bnew\s{1,5}((CoinHive|CoinImp)\.(Anonymous|User)\s*\(|Client\.Anonymous\s*\([^\n;]{1,200}\bthrottle\b)/
  condition:
    ($pool and any of ($option, $setting, $algorithm)) or $browser
}

rule password_theft {
  meta:
    title = "Reads saved passwords or wallets and sends data"
    message = "This file reads the place where a browser, a chat app or a crypto wallet keeps its secrets, and it also sends data over the network."
    fix = "Do not run this file. If you ran it, change your saved passwords from another computer and move your wallets."
    strong = true
    scope = "code"
  strings:
    $login = /["'\/\\]Login Data["'\/\\]/
    $firefox = /["'\/\\](logins\.json|key4\.db)["']/
    $profile = /["'\/\\](User Data|Local State|\.mozilla|Firefox[\/\\]{1,2}Profiles|google-chrome|BraveSoftware)["'\/\\]/
    $extensions = "Local Extension Settings"
    $metamask = "nkbihfbeogaeaoehlefnkodbefgpgknn"
    $wallet = /["'\/\\](Exodus[\/\\]{1,2}exodus\.wallet|Electrum[\/\\]{1,2}wallets|atomic[\/\\]{1,2}Local Storage[\/\\]{1,2}leveldb|wallet\.dat|\.config[\/\\]{1,2}solana[\/\\]{1,2}id\.json)\b/
    $discord = /\bdiscord(canary|ptb)?["'\/\\, ]{1,6}Local Storage["'\/\\, ]{1,6}leveldb/ nocase
    $send = /\b(requests\.post|httpx\.post|urlopen|axios\.post|axios\s*\(|request\.post|https?\.request|fetch|XMLHttpRequest|curl_exec|HttpClient|UploadFile|Invoke-WebRequest|Invoke-RestMethod|sendall|storbinary)\s*\(?/
    $drop = /(api\.telegram\.org\/bot|discord(app)?\.com\/api\/webhooks\/)/
  condition:
    any of ($send, $drop) and (
      for any i in (1..#profile) : (any of ($login, $firefox) in (@profile[i] - 2000..@profile[i] + 2000))
      or ($extensions and $metamask)
      or $wallet or ($discord and $drop)
    )
}

rule key_theft {
  meta:
    title = "Sends private keys"
    message = "This file reads a private SSH key and sends data to a place that attackers use to collect it."
    fix = "Do not run this file. If you ran it, replace your SSH keys everywhere you use them."
    strong = true
    scope = "code"
  strings:
    $upload = /\bcurl\s[^\n]{0,200}@["']?(~|\$HOME|\$\{HOME\}|\/root|\/home\/[^\/\s]{1,40})\/\.ssh\/(id_[a-z0-9]{2,10}|\*)([^.a-z0-9]|$)/
    $piped = /\bcat\s{1,5}["']?(~|\$HOME|\$\{HOME\}|\/root)\/\.ssh\/(id_(rsa|dsa|ecdsa|ed25519)|\*)["']?\s[^\n]{0,80}\|[^\n]{0,80}\b(curl|wget|nc|ncat)\s/
    $read = /\b(open|readFile|readFileSync|read_text|read_bytes|file_get_contents)\s*\([^\n]{0,120}\.ssh["'\/\\, ]{1,6}id_(rsa|dsa|ecdsa|ed25519)["'`]/
    $drop = /(api\.telegram\.org\/bot|discord(app)?\.com\/api\/webhooks\/|webhook\.site\/|\.pipedream\.net|\.oastify\.com|\.oast\.(fun|pro|live|site|online|me)|\.burpcollaborator\.net|\.ngrok(-free)?\.(io|app))/
  condition:
    $upload or $piped or ($read and $drop)
}

rule environment_theft {
  meta:
    title = "Sends all environment variables"
    message = "This code sends every environment variable of your computer over the network. They often hold passwords and access keys."
    fix = "Do not run this file. If you ran it, replace the keys that your environment variables held."
    strong = true
    scope = "python javascript"
  strings:
    $body = /\b(body|data)\s*:\s*JSON\.stringify\s*\(\s*(\{\s*(\.\.\.|env\s*:\s*))?process\.env\s*\}?\s*\)/
    $send = /\b(fetch|axios|got|request|needle|superagent|ajax|XMLHttpRequest|sendBeacon)\b/
    $post = /\b(axios|got|request|needle|superagent)\.post\s*\(\s*[^\n;]{1,200}[\s,(:.]process\.env\s*[,)}]/
    $python = /\b(requests|httpx)\.(post|put)\s*\(\s*[^\n;]{1,200}[\s,(=]os\.environ(\.copy\s*\(\s*\))?\s*[,)}]/
  condition:
    ($body and $send) or $post or $python
}

rule defender_off {
  meta:
    title = "Turns off Microsoft Defender"
    message = "This script turns off the virus protection of Windows. Malware does this before it installs itself."
    fix = "Do not run this file unless that is what you want. Check that Microsoft Defender is on if you ran it."
    strong = false
    scope = "code"
  strings:
    $preference = /\bSet-MpPreference\b[^\n]{0,200}-Disable(RealtimeMonitoring|IOAVProtection|BehaviorMonitoring|ScriptScanning|BlockAtFirstSeen)[\s:]{1,5}(\$true|1)/ nocase
    $service = /\bsc(\.exe)?["'\s,]{1,6}(stop|delete|config)["'\s,]{1,6}WinDefend\b/ nocase
    $registry = /\bDisable(AntiSpyware|RealtimeMonitoring)\b["']?[^\n]{0,60}(\/d|-Value)\s{1,5}["']?(0x0{0,7})?1\b/ nocase
  condition:
    any of them
}

rule backups_deleted {
  meta:
    title = "Deletes Windows backups"
    message = "This code deletes the copies that Windows keeps to restore files. Ransomware does this so that its victims cannot recover."
    fix = "Do not run this file. Remove the command unless this is a backup tool and you know why it is here."
    strong = true
    scope = "code"
  strings:
    $vssadmin = /\bvssadmin(\.exe)?["'\s,]{1,6}delete["'\s,]{1,6}shadows\b/ nocase
    $wmic = /\bwmic(\.exe)?["'\s,]{1,6}shadowcopy["'\s,]{1,6}delete\b/ nocase
    $wmi = /\bWin32_ShadowCopy\b[^\n]{0,120}(\.Delete\s*\(|Remove-(WmiObject|CimInstance))/ nocase
    $wbadmin = /\bwbadmin(\.exe)?["'\s,]{1,6}delete["'\s,]{1,6}(catalog|systemstatebackup)\b/ nocase
    $recovery = /\bbcdedit(\.exe)?["'\s,]{1,6}\/set\b[^\n]{0,60}\brecoveryenabled["'\s,]{1,6}no\b/ nocase
  condition:
    any of them
}

rule office_macro {
  meta:
    title = "Office macro that starts programs"
    message = "This Office file holds a macro that runs by itself when the file opens, and that can start other programs."
    fix = "Do not allow macros in this file. Ask its author for a copy without macros."
    strong = false
    scope = "any"
  strings:
    $project = "_VBA_PROJECT" wide
    $auto = /\b(Auto_?Open|Document_?Open|Workbook_?Open|Auto_?Exec)\b/ nocase
    $run = /\b(Shell|ShellExecute[AW]?|URLDownloadToFile[AW]?|WScript\.Shell|Shell\.Application)\b/ nocase
  condition:
    uint32be(0) == 0xD0CF11E0 and all of them
}
