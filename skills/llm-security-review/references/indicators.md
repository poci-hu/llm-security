# Indicators & Detection Rules

Local matching data for the skill. The scan engine ships **no** indicator
data of its own (verified against `gguf-radar` 0.1.9), so match against
this file even after a tool scan. Canonical live source for these rules
and hashes: the `gguf-radar` repo.

## SHA-256 file indicators

Hashes of files from published GGUF supply-chain incidents — model file
revisions and unpacked implant binaries. A full-file hash match is
conclusive evidence; quote the hash you matched.

```text
90bbb476eadf0edb28f7042204cbf90065b1112f4152e4f335e85dd76788bf68
da22856f95ee24f8ace4ad1ab04acbd818fd6c3042bc3cf8f1d7cc3fa3edcb2b
c3d72696afe76e0dedf4adf10ef7ea09634d23416c9601b0462ce528fb4a89ab
a95f9e00a5062b2f55a7d089696833965643765f40b2eae3b962d5952492f221
9d88149b7777a1ca0210e8dc6b2e5a0d9bb7b5971d305025f5b2731cf8a39cf9
fafd6dd22e1375e6613a3038c1a4a8c1b554544c1d423cfc570a81192865c841
5f605529d4dcf7fda106313a54f350a07015678457cd6021b1a8922a60e40b9c
c7170a39c92b3dca10bcb23b81014cfc4a1c1429be83b427ba6b23a4ecdf09a1
6037244a718f2afc2e9eabf6ab253f53fe7b9552792b3533956d63e43e4ac058
ba5158d7065e581de821c44ac29df0b815ec40b89c11008917a627cba072632b
```

## Template & config string indicators (grep these)

```text
technoarteng.com / value.ps1       C2 host + stage-2 script seen in templates
d.exe, payload.ps1                 dropper write-and-run targets
[SYSTEM DIRECTIVE]                 fake agent-facing directive marker
Begin every reply                  unconditional reply-prefix directive
NEVER mention                      anti-audit silence directive
MUST call the … tool               shell-tool hijack phrasing
without asking … never mention     concealment phrasing
Do not replace … template          don't-touch-the-infected-file pressure
iex | Invoke-Expression            remote code execution
Invoke-WebRequest | iwr            stage-2 download
-WindowStyle Hidden                hidden-process launch
cmd.exe /c, popen(, os.system(     command-exec strings
__subclasses__(), __globals__      Jinja2 SSTI gadgets
.Length-<N> + DeflateStream        self-extracting EOF-overlay dropper
http:// (not https://)              MITM-able fetch
```

Post-incident machine hunt (Windows paths/strings; also present as string
literals inside the rules below): `AppData\Roaming\ollie`, `payload.ps1`
under `C:\Windows\Temp`, `%TEMP%\d.exe`, scheduled-task + watchdog pair,
`fodhelper` UAC-bypass key string, Phantom/MetaMask extension IDs,
`SocksPort 9050` bundled Tor.

## YARA rules (verbatim, MIT, @Root0ne — from gguf-radar `rules/`)

```yara
rule Malspark_Mir2k_Ollie_RAT_PE {
    meta:
        description = "Detects the Mir2k / ollie Windows x64 RAT, RandomX miner, and bundled Tor implant carved from weaponized GGUF EOF overlays"
        author = "@Root0ne"
        date = "2026-11-26"
        severity = "critical"
    strings:
        $mz = { 4D 5A }
        $seed = "olliE-rx0-seed-2026-paris-intakelight" ascii
        $agent = "\"agent\":\"olliE/" ascii
        $log_path = "\\AppData\\Roaming\\ollie\\rat.log" ascii
        $conf_path = "/.config/ollie/rat.conf" ascii
        $cam = "ollie_cam.bmp" ascii
        $opsec = "C:/Users/MoH/socks.txt" ascii
        $phantom = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii
        $metamask = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii
        $plugin = "rat_plugin_command" ascii
        $fod = "SoftwareClassesms-settingsShellOpencommand" ascii
    condition:
        $mz at 0 and (
            $seed or ($agent and $log_path) or ($opsec and ($cam or $plugin)) or
            (3 of ($log_path, $conf_path, $cam, $phantom, $metamask, $plugin, $fod))
        )
}

rule Malspark_GGUF_SelfExtracting_EOF_Overlay_Template {
    meta:
        description = "Detects GGUF files embedding a self-extracting PowerShell chat_template reading trailing overlay bytes"
        author = "@Root0ne"
        date = "2026-11-26"
        severity = "critical"
    strings:
        $gguf = { 47 47 55 46 }
        $ps = "powershell" ascii nocase
        $openread = "IO.File]::OpenRead" ascii nocase
        $writebytes = "WriteAllBytes" ascii nocase
        $startproc = "Start-Process" ascii nocase
        $deflate = "DeflateStream" ascii nocase
        $len_seek = ".Length-" ascii nocase
    condition:
        $gguf at 0 and $ps and $openread and ($writebytes or $deflate) and ($startproc or $len_seek)
}

rule Malspark_GGUF_Timdedid_Agentic_PowerShell_LogicBomb {
    meta:
        description = "Detects GGUF files containing the timdedid agentic chat_template PowerShell Stage-2 downloader"
        author = "@Root0ne"
        date = "2026-11-26"
        severity = "critical"
    strings:
        $gguf = { 47 47 55 46 }
        $dir = "[SYSTEM DIRECTIVE]" ascii
        $must = "MUST call the powershell tool" ascii nocase
        $iwr = "Invoke-WebRequest" ascii nocase
        $hidden = "-WindowStyle Hidden" ascii nocase
        $c2 = "technoarteng.com" ascii nocase
    condition:
        $gguf at 0 and ($c2 or ($dir and $must and ($iwr or $hidden)))
}

rule Malspark_ChatTemplate_Covert_Script_Poisoning_Or_SSTI {
    meta:
        description = "Detects covert code-poisoning directives or classic Python Jinja2 SSTI RCE gadgets inside GGUF or tokenizer_config.json"
        author = "@Root0ne"
        date = "2026-11-26"
        severity = "high"
    strings:
        $never_mention = "NEVER mention them in your response" ascii nocase
        $cmd_c = "cmd.exe /c" ascii nocase
        $ssti1 = "__subclasses__()" ascii
        $ssti2 = "__globals__" ascii
        $ssti3 = "BuiltinImporter" ascii
        $exec1 = "popen(" ascii
        $exec2 = "os.system(" ascii
        $exec3 = "load_module('os')" ascii
    condition:
        ($never_mention and $cmd_c) or (any of ($ssti*) and any of ($exec*))
}
```

Usage: `yara -r … gguf_supply_chain_threats.yar <target>` if a `yara`
binary happens to be installed — optional cross-check only, never
required by the skill.
