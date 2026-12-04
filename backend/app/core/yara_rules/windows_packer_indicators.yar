rule Windows_UPX_Packer_Marker
{
    meta:
        description = "Detects a UPX marker in a Windows executable"
        category = "packer"
        severity = "medium"
        confidence = "medium"

    strings:
        $upx = "UPX!" ascii

    condition:
        uint16(0) == 0x5A4D and
        $upx
}
