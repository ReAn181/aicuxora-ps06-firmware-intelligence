rule external_retrieval {
    strings:
        $indicator = /wget |curl / nocase
    condition:
        $indicator
}

rule obfuscation {
    strings:
        $indicator = /base64 -d|base64 --decode/ nocase
    condition:
        $indicator
}

rule network_destinations {
    strings:
        $indicator = /https?:\/\/|ftp:\/\// nocase
    condition:
        $indicator
}

