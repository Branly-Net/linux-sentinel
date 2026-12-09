rule Linux_Sentinel_Test_Marker
{
    meta:
        description = "Rule pengujian LINUX SENTINEL"
        author = "LINUX SENTINEL"
        severity = "low"

    strings:
        $marker = "LINUX_SENTINEL_YARA_TEST_MARKER"

    condition:
        $marker
}
