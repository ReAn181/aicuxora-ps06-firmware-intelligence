rule embedded_credentials {
    strings:
        $indicator = /password[ :=]+[^ \r\n]|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY/ nocase
    condition:
        $indicator
}

