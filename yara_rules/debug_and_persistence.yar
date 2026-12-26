rule debug_services {
    strings:
        $indicator = /telnetd|gdbserver/ nocase
    condition:
        $indicator
}

rule persistence {
    strings:
        $indicator = /rc[.]local|\/etc\/cron/ nocase
    condition:
        $indicator
}

