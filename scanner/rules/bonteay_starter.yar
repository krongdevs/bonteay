/* Starter local YARA rules for Bonteay File Scanner (auto-used when `yara` is installed). */

rule Bonteay_EICAR_Test_File
{
    meta:
        description = "Standard harmless EICAR antivirus test signature"
        severity = "CRITICAL"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $eicar
}

rule Bonteay_Telegram_Exfiltration_Endpoint
{
    meta:
        description = "Suspicious Telegram Bot API or Discord Webhook exfiltration indicator"
        severity = "HIGH"
    strings:
        $tg = "api.telegram.org/bot" ascii nocase
        $dc = "discord.com/api/webhooks" ascii nocase
    condition:
        any of them
}

rule Bonteay_Encoded_PowerShell_Dropper
{
    meta:
        description = "Encoded or download-execute PowerShell script pattern"
        severity = "HIGH"
    strings:
        $ps = "powershell" ascii nocase
        $enc = "-encodedcommand" ascii nocase
        $enc2 = "-enc " ascii nocase
        $dl = "downloadstring" ascii nocase
        $iex = "invoke-expression" ascii nocase
    condition:
        $ps and (any of ($enc, $enc2, $dl, $iex))
}

rule Bonteay_Office_VBA_Macro_Indicator
{
    meta:
        description = "Legacy or OOXML Office VBA macro indicator"
        severity = "HIGH"
    strings:
        $vba = "vbaProject.bin" ascii nocase
        $auto = "AutoOpen" ascii nocase
        $docopen = "Document_Open" ascii nocase
    condition:
        $vba or ($auto and $docopen)
}
