// Regras genéricas do REA Core: indicadores de comportamento e de empacotamento.
// Não identificam famílias específicas; servem de triagem. Cada acerto precisa de revisão humana.

rule Windows_Process_Injection_APIs : windows injection
{
  meta:
    description = "Imports usados em injeção de código em outro processo"
    severity = "medium"
  strings:
    $a = "VirtualAllocEx"
    $b = "WriteProcessMemory"
    $c = "CreateRemoteThread"
    $d = "NtUnmapViewOfSection"
    $e = "SetThreadContext"
    $f = "QueueUserAPC"
  condition:
    uint16(0) == 0x5A4D and 3 of them
}

rule PowerShell_Download_Cradle : script downloader
{
  meta:
    description = "Baixa e executa conteúdo via PowerShell"
    severity = "high"
  strings:
    $iex = "IEX" nocase fullword
    $inv = "Invoke-Expression" nocase
    $dl1 = "DownloadString" nocase
    $dl2 = "DownloadFile" nocase
    $dl3 = "Net.WebClient" nocase
    $enc = "-EncodedCommand" nocase
    $b64 = "FromBase64String" nocase
  condition:
    not uint32(0) == 0x464C457F and not uint16(0) == 0x5A4D and
    (((any of ($iex, $inv)) and (any of ($dl*))) or ($enc and $b64))
}

rule Shell_Download_And_Execute : linux script downloader
{
  meta:
    description = "Script que baixa, torna executável e roda um arquivo"
    severity = "medium"
  strings:
    $get = /(wget|curl)\s+(-[A-Za-z]+\s+)*https?:\/\//
    $chm = "chmod +x" nocase
    $tmp = /\/(tmp|dev\/shm|var\/tmp)\//
    $pipe = /\|\s*(sh|bash)\b/
  condition:
    not uint32(0) == 0x464C457F and not uint16(0) == 0x5A4D and
    $get and ($chm or $pipe) and $tmp
}

rule Linux_Reverse_Shell_Strings : linux backdoor
{
  meta:
    description = "Padrões clássicos de reverse shell"
    severity = "high"
  strings:
    $a = "/dev/tcp/"
    $b = "bash -i"
    $c = "nc -e" 
    $d = "mkfifo /tmp/"
    $e = "socat exec:"
  condition:
    ($a and $b) or $c or ($d and $e)
}

rule Crypto_Miner_Indicators : miner
{
  meta:
    description = "Strings de mineradores de criptomoeda"
    severity = "medium"
  strings:
    $a = "stratum+tcp://" nocase
    $b = "xmrig" nocase
    $c = "cryptonight" nocase
    $d = "monero" nocase
  condition:
    $a or 2 of ($b, $c, $d)
}

rule Webshell_PHP_Eval_Input : webshell php
{
  meta:
    description = "PHP que executa entrada do usuário"
    severity = "high"
  strings:
    $open = "<?php"
    $ev1 = "eval(" nocase
    $ev2 = "assert(" nocase
    $ev3 = "system(" nocase
    $in1 = "$_POST"
    $in2 = "$_REQUEST"
    $in3 = "$_GET"
    $b64 = "base64_decode(" nocase
  condition:
    filesize < 1MB and not uint32(0) == 0x464C457F and not uint16(0) == 0x5A4D and
    $open and any of ($ev*) and (any of ($in*) or $b64)
}

rule Packed_UPX : packer
{
  meta:
    description = "Binário empacotado com UPX (conteúdo real fica comprimido)"
    severity = "info"
  strings:
    $a = "UPX0"
    $b = "UPX1"
    $c = "UPX!"
  condition:
    2 of them
}

rule Embedded_PE_In_Non_PE : windows dropper
{
  meta:
    description = "Cabeçalho MZ seguido do DOS stub de um PE dentro de arquivo que não é PE (payload embutido ou overlay). Linkers e emuladores também contêm esse padrão."
    severity = "info"
  strings:
    // "MZ" ... "This program" dentro dos primeiros ~100 bytes de um cabeçalho real
    $mz = { 4D 5A [56-110] 54 68 69 73 20 70 72 6F 67 72 61 6D }
  condition:
    $mz and (not uint16(0) == 0x5A4D or #mz > 1)
}

rule Private_Key_Material : secrets
{
  meta:
    description = "Chave privada PEM completa (cabeçalho e corpo) embutida no arquivo"
    severity = "medium"
  strings:
    $k = /-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\r\n]+[A-Za-z0-9+\/=\r\n]{60,}/
  condition:
    $k
}

rule Android_Test_Keys_Build : android firmware
{
  meta:
    description = "Firmware Android assinado com chaves de teste públicas (comum em ROMs genéricas e TV Boxes)"
    severity = "medium"
  strings:
    $a = "ro.build.tags=test-keys"
  condition:
    $a
}

rule Android_Debuggable_Build : android firmware
{
  meta:
    description = "Build Android depurável / ADB root habilitado"
    severity = "medium"
  strings:
    $a = "ro.debuggable=1"
    $b = "ro.secure=0"
    $c = "service.adb.root=1"
  condition:
    any of them
}

rule Android_SMS_Abuse_Indicators : android sms
{
  meta:
    description = "Classes/métodos ligados a envio e interceptação de SMS"
    severity = "info"
  strings:
    $a = "sendTextMessage"
    $b = "abortBroadcast"
    $c = "android.provider.Telephony.SMS_RECEIVED"
    $d = "SmsManager"
  condition:
    ($a or $d) and ($b or $c)
}

rule Tool_Mimikatz_Strings : windows credential_theft
{
  meta:
    description = "Strings características do mimikatz"
    severity = "high"
  strings:
    $a = "sekurlsa::logonpasswords" nocase
    $b = "gentilkiwi" nocase
    $c = "mimikatz" nocase wide ascii
  condition:
    any of them
}
