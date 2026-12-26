rule privilege_anomalies {
    strings:
        $indicator = /chmod 4777|chmod 4755|chmod 777/ nocase
    condition:
        $indicator
}

