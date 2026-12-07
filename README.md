# GCE AMD SEV-SNP Attestation 

This is a simple cli which manually verifies a GCP AMD-SNP VM using `go-sev-guest` and is basically a step by step replay of the major steps outlined in:

* [Retrieve launch endorsements with your own tools](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware#retrieve_launch_endorsements_with_google_tools)

What this code does in order:

1. Download or locally read AMD's root and intermediate CA certificates
2. Use `go-sev-guest` to make an `Extended Report` request with a user-specified `reportData` (nonce, for example)
3. Verify the `reportData` sent in is included back through the response report
4. Extract the `measurement` from the report and verify the value is what the user expects
5. Extract the `TCBVersion` and ChipID values from the report
6. Acquire the AMD SEV-SNP `VCEK` certificate by either
   - From TCB:  `attestation.GetCertificateChain().GetVcekCert()`
   - From AMD KDS:  `https://kdsintf.amd.com/vcek/v1/Milan/[chipID]?blSPL=[BlSpl]&teeSPL=[TeeSpl&snpSPL=[SnpSpl]&ucodeSPL=[UcodeSpl]`
7. Parse and validate `VCEK`
   - Compare the x509 extensions values to what the attestation report provides
   - Compare the TCBVersion values
   - Compare chipID set in the x509 extension with what we saw in the attestation report
8. Verify the VCEK is signed by the AMD roots and Intermediate
9. Extract the signature and the signedcomponent from the `extended attestation report` and verify it was signed by the `VCEK`
10. Acquire the launch endoresment either from the 
    - from attestation report: `attestation.GetCertificateChain().GetExtras()["9f4116cd-c503-4f5a-8f6f-fb68882f4ce2"]`
    - from Google Cloud Storage `gs://gce_tcb_integrity/ovmf_x64_csm/sevsnp/384_BIT_MEASUREMENT.binarypb`
11. Parse the launch endorsement binary proto and extract
    - launchendorsement = `VMLaunchEndorsement`
    - uefiGolden = `VMGoldenMeasurement`
12. Comapre the launch policy extracted from proto is what is expected
13. Compare all the endorsement measurements against any values the user supplied
14. Acqure the GCP UEFI binary either from
    - GCS: `gs://gce_tcb_integrity/ovmf_x64_csm/%s.fd", hex.EncodeToString(uefiGolden.GetDigest())`
    - local file
15. Verify UEFI binary sha384 digest matches what we see in the golden image proto `uefiGolden.GetDigest()`
16. Download or locally read the GCP TCB Root CA
    - URL: `"https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt"`
17. Verify the cert from the golden image was issued by the GCE TCB Root
    - `uefiGolden.GetCert()`
18. Verify the launch endporsment bytes was signed by the cert from the golden image
    - signature := `launchendorsement.GetSignature()`
	- lebytes := `launchendorsement.GetSerializedUefiGolden()`
    - signed by `uefiGolden.GetCert()`

>>> Note, the steps and code here is not supported by Google and has not been reviewd.

Also see

- [GCP: Verify a Confidential VM instance's firmware](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware)
- [GCP: AMD SEV-SNP measurement register](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/measurement-register-contents#snp)
- [gcp-tcb-verifier](https://github.com/google/gce-tcb-verifier/tree/main/gcetcbendorsement/)
- [](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf)

---

### `Options`

| Option | Description |
|:------------|-------------|
| **`-downloadAMDCerts`** | Download the AMD root and intermediate certificates (default: `true`) |
| **`-amdRootPEMFile`** | read amd roots from file (PEM format) (default: ``) |
| **`-amdIntermediatePEMFile`** | read amd intermediate from file (PEM format) (default: ``) |
| **`-downloadChipCert`** | Downlaod the chip cert from AMD instead of from attestation) (default: `false`) |
| **`-amdCertURL`** | AMD certs bundle URL (default `https://kdsintf.amd.com/vcek/v1/Milan/cert_chain`) |
| **`-reportData`** | user provided userData field to include in the attestation in hex(default: `c3174820fec9154498e3048006d80eb6df258fdfa2b8c78b025038bf83c557d515dd1aa482dbda821877d6f8206a24e81a975ce61d4c8d29b6ff475349f782b1`) |
| **`-extendedReportFile`** |  Write the extended report FIle (default: `extended_report.bin`) |
| **`-attest`** |  Do attestation and verify; if false, just verify using attestation saved to extendedReportsFile (default: true) |
| **`-expectedAttestationMeasurment`** | Endorsment value expected from attestation(default: `f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28`) |
| **`-expectedPlatformInfoValue`** | Expected int value of Platform Info (eg 37=0x25) (default: `37`) |
| **`-guestPolicyValue`** | Guest policy to expect (default: `196608` ) |
| **`-endorsmentMeasurments`** | Endorsement measurments formatted as index1:value1,index2,value2... (default: `"`) |
| **`-downloadLaunchEndoresements`** | Download GCP Launch Endorsements  or extract from attestation (default: `true`) |
| **`-downloadTCBCerts`** | Download GCP TCB Certifiates (default: `true`) |
| **`-gcpTCBCertURL`** | GCP TCB Certifiate URL (PEM format) (default: `"https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt"`) |
| **`-gcpTCBCertFile`** | GCP Root TCB Certificate  (DER format) (default: ``) |
| **`-downloadUEFI`** | Download GCP UEFI file (default: `true`) |
| **`-uefiFile`** | GCP UEFI File (default: ``) |
| **`-debug`** | debug logs (default `false`) |


### Setup

Create a GCP confidential VM with SEV-SNP:

```bash
gcloud compute instances create confidential1 \
    --zone=us-central1-a \
    --machine-type=n2d-standard-2 \
    --maintenance-policy=TERMINATE \
    --provisioning-model=STANDARD \
    --shielded-secure-boot \
    --shielded-vtpm \
    --shielded-integrity-monitoring \
    --reservation-affinity=any --boot-disk-size=50GB \
    --confidential-compute-type=SEV_SNP
```

then run the cli which will download the certs

```bash
## download all certs and UEFI
go run main.go --debug --downloadAMDCerts -downloadLaunchEndoresements --downloadUEFI  --downloadTCBCerts

## use a local version of the certs, uefi and launch binary proto launch endorsements
go run main.go  --downloadAMDCerts=false --amdRootPEMFile=resources/amdRoot.pem -amdIntermediatePEMFile=resources/amdIntermediate.pem  \
  -downloadLaunchEndoresements=false  \
  --downloadUEFI=false --uefiFile=resources/3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3.fd  \
  --downloadTCBCerts=false --gcpTCBCertFile=resources/GCE-cc-tcb-root_1.crt \
  --expectedAttestationMeasurment=f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28
```

If you want to provide measurments you expect to see in the UEFI, set the `--endorsmentMeasurments` flag and specify comma separated  `index:hex_value` you expect to see

```bash
go run main.go --debug --downloadAMDCerts -downloadLaunchEndoresements --downloadUEFI  --downloadTCBCerts \
  --expectedAttestationMeasurment=f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28 \
  --endorsmentMeasurments=2:f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28,112:fc3c1fd9f8a7afcb582ea503fb86b8f567d594d1b206185ed463d283bbb69598684c40c7804635f2c799e8cea9d4eaa3
```

with output defaults:

```bash
$ go run main.go

- downloading AMD Certs [https://kdsintf.amd.com/vcek/v1/Milan/cert_chain]
- requesting extended report
- Product Name: SEV_PRODUCT_MILAN
- Platform Info: 37
    SMT Enabled:             true
    TSME Enabled:            false
    ECC Enabled:             true
    RAPL Disabled:           false
    Ciphertext Hiding DRAM:  false
    Alias Check Complete:    true
    TIO Enabled:             false
- platform info value match;  expected [37602565571520], got [37]
- verified reportData values match;  expected [c3174820fec9154498e3048006d80eb6df258fdfa2b8c78b025038bf83c557d515dd1aa482dbda821877d6f8206a24e81a975ce61d4c8d29b6ff475349f782b1], got [c3174820fec9154498e3048006d80eb6df258fdfa2b8c78b025038bf83c557d515dd1aa482dbda821877d6f8206a24e81a975ce61d4c8d29b6ff475349f782b1]
- verified report measurement values match;  expected [f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28], got [f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28]
- hardwareID from attestation [037b486e8a0823801b0df3d634bbf1944de49fa848cc82a21f7f6163df046352e0e866bff4bef97f1fc06253c716e83ec8b669dcef7dfa1abc67d67a0c23c94a]
- reading veck from attestation
- verified vceck was signed by AMD roots
- verified report was signed by vcek
- downloading launch endorsments from GCS: gs://gce_tcb_integrity/ovmf_x64_csm/sevsnp/f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28.binarypb
- guest policy matched: expected 196608, got 196608
guest policies from attestation
  ABIMajor: 0
  ABIMinor: 0
  CXLAllow: false
  CiphertextHiding: false
  Debug: false
  MemAES256XTS: false
  PageSwapDisable: false
  RAPLDis: false
  SMT: true
  SingleSocket: false
crosschecking uefi golend image measurments
verifying uefi binary
- downloading UEFI from gs://gce_tcb_integrity/ovmf_x64_csm/3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3.fd
- UEFI hash matches expected value from golden image expected 3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3,  got 3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3
- download gcp tcb certs https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt
- verified cert from the golden image was issued by the GCE TCB Root
- verified golden image UEFI signature is valid
```

THe AMD extended report proto response:

```json
{
  "report": {
    "version": 5,
    "policy": "196608",
    "familyId": "AAAAAAAAAAAAAAAAAAAAAA==",
    "imageId": "AAAAAAAAAAAAAAAAAAAAAA==",
    "signatureAlgo": 1,
    "currentTcb": "16221684382811815940",
    "platformInfo": "37",
    "reportData": "wxdIIP7JFUSY4wSABtgOtt8lj9+iuMeLAlA4v4PFV9UV3Rqkgtvaghh31vggaiToGpdc5h1MjSm2/0dTSfeCsQ==",
    "measurement": "9nkAhR4lo3jwS01LXx6kQQwR3rdOl93MfjNjoz9uHbt4gNMEAFOHvJjpy9zuxOoo",
    "hostData": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "idKeyDigest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "authorKeyDigest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "reportId": "Zm4VGar3UDlTFis5+gJLEQsi18ZjFfpQbqSBrLWUmUI=",
    "reportIdMa": "//////////////////////////////////////////8=",
    "reportedTcb": "16221684382811815940",
    "chipId": "A3tIbooII4AbDfPWNLvxlE3kn6hIzIKiH39hY98EY1Lg6Ga/9L75fx/AYlPHFug+yLZp3O99+hq8Z9Z6DCPJSg==",
    "committedTcb": "16221684382811815940",
    "currentBuild": 3,
    "currentMinor": 58,
    "currentMajor": 1,
    "committedBuild": 3,
    "committedMinor": 58,
    "committedMajor": 1,
    "launchTcb": "16221684382811815940",
    "signature": "RW+TTqSWdzUf6UDr8C0e8cfd0HDSwW/rd7U0nGc0xzSKMtccMv7EixjvFcX12tTpAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQxU/0pczvcfoOZugi1M/mv7SlqwqtDygm5mPsuBUNYHc2kOFscMasc68tQXQgdDVAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "cpuid1eaxFms": 10489617,
    "launchMitVector": "4075",
    "currentMitVector": "4075"
  },
  "certificateChain": {
    "vcekCert": "MIIFQzCCAvegAwIBAgIBADBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwezEUMBIGA1UECwwLRW5naW5lZXJpbmcxCzAJBgNVBAYTAlVTMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExHzAdBgNVBAoMFkFkdmFuY2VkIE1pY3JvIERldmljZXMxEjAQBgNVBAMMCVNFVi1NaWxhbjAeFw0yNjExMDExNzM2NTVaFw0zMzExMDExNjM2NTVaMHoxFDASBgNVBAsMC0VuZ2luZWVyaW5nMQswCQYDVQQGEwJVUzEUMBIGA1UEBwwLU2FudGEgQ2xhcmExCzAJBgNVBAgMAkNBMR8wHQYDVQQKDBZBZHZhbmNlZCBNaWNybyBEZXZpY2VzMREwDwYDVQQDDAhTRVYtVkNFSzB2MBAGByqGSM49AgEGBSuBBAAiA2IABPB8AOrW4VqKsFuqaqVcq7VIEvjSmEv6NizkoUwPWtauyWNssl5GY7WvtKVR8uY5L/FEsBxype/diUDSvsYh+uhxXQsUmkbfrc61SWdbOAj0Rs5LwzGd0Vj+u7F/UcJutqOCARcwggETMBAGCSsGAQQBnHgBAQQDAgEAMBcGCSsGAQQBnHgBAgQKFghNaWxhbi1CMDARBgorBgEEAZx4AQMBBAMCAQQwEQYKKwYBBAGceAEDAgQDAgEAMBEGCisGAQQBnHgBAwQEAwIBADARBgorBgEEAZx4AQMFBAMCAQAwEQYKKwYBBAGceAEDBgQDAgEAMBEGCisGAQQBnHgBAwcEAwIBADARBgorBgEEAZx4AQMDBAMCAR8wEgYKKwYBBAGceAEDCAQEAgIA4TBNBgkrBgEEAZx4AQQEQAN7SG6KCCOAGw3z1jS78ZRN5J+oSMyCoh9/YWPfBGNS4Ohmv/S++X8fwGJTxxboPsi2adzvffoavGfWegwjyUowQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgIFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgIFAKIDAgEwA4ICAQA8xXY+PYjXpK4X4V00VgbDlJUQ8dIOjuAPGJ+hwV5MOdMWCwEMgGqHrWz8s5Ck8Qk8u3BVGdwneV79fbte153zE4Mgqoo2UGbWTBArkJdlDCdVCz7urXc98QniTO1J5UMnHNM1aSVysrKKetWhYblMh08zzGOV9Ece80AMd7/HaY+QHhFI94AorW/zQlFvxhyi60eFV7uJkwKJl+DRULsplfp0r6DWDN4rIyQQL93a9AgYY/DEsSX+fvAg7J/kBwyMZEtE/ptp991UE1PMvOgfHYq57gLIRpuAHxvU+sAZj3Kj+lUkpROFtTLfLrFQtUKQCQg4YWqRhnp10euOkiM96FG9FAiBQaIO/fOEC27pCATfX7fOttbLHpksYHbiBqeiSrKVH/xwmVWAL+uMerI0q2JBerPJIHN6VCXDgf3M+zk/sUvulYeYEdz//B6IeuRM/2w0G+B2xKa6C20gpyDaVtEhnqa3JPqxSta+4in5V+eUQxPtMKCX56ipwM0IHhzUmIVwB3kCCk7ObjxhGEqOCS6i86bJAq5UmwkYVYf0rHkHSPes+fJoXE5Mq6Rg9srX7DB+/MzvTOGKCtLz9zbticNG25NULHGVv8HC8qmjlN34Z82IzbUuhE/OsC2Cawgh1uOtoEmW4A1DIoGtecP7H71gPDFwd8igBpSYd5l/RQ==",
    "askCert": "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",
    "arkCert": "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",
    "extras": {
      "9f4116cd-c503-4f5a-8f6f-fb68882f4ce2": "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aE1EClZWTkJNUXN3Q1FZRFZRUUlFd0pYUVRFUk1BOEdBMVVFQnhNSVMybHlhMnhoYm1ReER6QU5CZ05WQkFvVEJrZHYKYjJkc1pURVVNQklHQTFVRUN4TUxSVzVuYVc1bFpYSnBibWN4R0RBV0JnTlZCQU1URDBkRFJTMWpZeTEwWTJJdApjbTl2ZERFS01BZ0dBMVVFQlJNQk1UQWVGdzB5TXpFd01UWXlNVFUwTWpWYUZ3MDBPREV3TVRVeU1UVTBNalZhCk1Ic3hEREFLQmdOVkJBWVRBMVZUUVRFTE1Ba0dBMVVFQ0JNQ1YwRXhFVEFQQmdOVkJBY1RDRXRwY210c1lXNWsKTVE4d0RRWURWUVFLRXdaSGIyOW5iR1V4RkRBU0JnTlZCQXNUQzBWdVoybHVaV1Z5YVc1bk1SZ3dGZ1lEVlFRRApFdzlIUTBVdFkyTXRkR05pTFhKdmIzUXhDakFJQmdOVkJBVVRBVEV3Z2dJaU1BMEdDU3FHU0liM0RRRUJBUVVBCkE0SUNEd0F3Z2dJS0FvSUNBUUMyR3VMbks2cFZLWERjREtwbzhsNE5aRjhoRzRvV0t2NTJQTzA4RXUrMVRBWUgKM0FBVHJDSlVDYUJ4QkR5Z1NDelV6UWszZHVwczQzK0haOVRKaDVXNmpMZVZPZEYxN3hreGdSSENXNFVQRXUwVQpyb055aFJRK2dQanlTNTVVNElKbWsxczZTdDltNGVJSVgyT0o4K2RYM2xUZ3huLytJbm1oc2hGN1BzR25vMjQvClpEQlhHd1UrcDRVM1h2SUc1bUFLdnhoMWZCSkI5OGx1YlZIWnNBSHlTWGtMWTJQWTRtWkxqUGdqRVAvdms2b20KM3NjMFFpK1hnUUN3NDdiVGZ0VVJ4MXhod1ZGajYvanAzcVdQOFI3NlRzRWZmVzY4ZHNSVk5BNmU0WWd0TXRNUgpYSWUydkl1QWVBcStQYjRlOEYvcElFaE9Razc1dWRrSjd1TzZuaGF1MjZLaUdJZVNaR0JPRm5Eb3p4clNZbXNtCkdZUFh1YjgySlhFY2JacGhodXFwV0xHZFBtUWR2Y3VWOGhXSnVuWWtvc2lSRVZERnpBdHJCQW9yVjVGdk5Nd0UKN2J3aGhhRkwrM0RIZXVtRkZiVXJCSWpLNFBBMlFqQzViOGtDdExIV1NtM0RVVUhGSktXNGI3Mlo2K0t0MWpGNworcTVBSk9JbGJFbGpHeU9IVkxVNTc1bEdaMkdQL2N4R1lIVWxSc29mRFB4M2V1ZDFtK29EczdkdnFBcXV1REJVCjVYbmYwWkFWN0Rub0xUUzB4eXBSMjRjZ3ZwU1VVajdoYnlrekxhc3V3TkQwZGx3cWxqSFZuazZOWGx1SlFtNzAKZklyTWhsa29Ddm1WTVduSVVrWTFSVVl6UFdMazkyWENlMkwxQUw1bUhTTHEwYlFLRWJKOGxSdnhXb1RneXdJRApBUUFCbzBVd1F6QU9CZ05WSFE4QkFmOEVCQU1DQVFZd0VnWURWUjBUQVFIL0JBZ3dCZ0VCL3dJQkFEQWRCZ05WCkhRNEVGZ1FVY2FlZDBCRmh0YkVrOW4zdHJQMkMrL0ZySlQwd1FRWUpLb1pJaHZjTkFRRUtNRFNnRHpBTkJnbGcKaGtnQlpRTUVBZ0VGQUtFY01Cb0dDU3FHU0liM0RRRUJDREFOQmdsZ2hrZ0JaUU1FQWdFRkFLSURBZ0VnQTRJQwpBUUI0czlndGtIQ0oyeTZFSHJqaFBqY2RYN3lsU09zeUovODlDSm01eDhjYWw2MDFkS3ZxK2c2STdnZ1c5YmlyClA3LzQ5aW9LNElxbHdRcWhwMitKVHdJL3lySlRKMmJGUjZhTDFEVmRndjBiTFN5QnhzMDZ1ZXd5RDVtWTVHUlUKMUthRTlrVnFBL3lPd2puVE5zQyt2ampqenp6Ynd4OHd4NWdWY3gzWWJtUW0zRllwUitXRUw3Y2tSaC84aGlPOQp6a3I5bkpzbFZWcHd0blV3SURveXY5SUpZVGZrRURGcGZUMk9NSy9yY1ladzV4ZXVzUER5c1hhV0wxRjVBcXR3CnpYa1hFdEZaNG9TQUlQZEhxemlHRlB4U3c2a3hRRGNDUHZVV3paeE5IbjFTTjdoZUJ0WlFkQVpKTEFEMHkxa3oKNDFwOVh1WkZxbU9PVHdLeTROSWIrNXNlZnBSQVJCaSszeEwvaHhHcFNHTmhZY0l1Z1EwUWdLbzFHZElTRUN0SApCTjVSNWlGZzdKZEhjM3RUQXQ5WGhMVzZOZXlxMXd0RzVtTnFCTDAzc0xIeHAwWStIc3BUQTNwL2lJOHRzVkVwCjVRQjZ1akNoTUZJYkVoZFhKTjY4M05neUxPSnYzTmJBck8vdmtJdkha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"
    }
  },
  "product": {
    "name": "SEV_PRODUCT_MILAN",
    "machineStepping": 0
  }
}
```

#### Verify only

Given a JSON attestation proto, you can veirfy by just setting the `--attest=false` flag

```bash
### the following will do the attestation plus verification and write the extended report and launch endorsements to a file
$ go run main.go --extendedReportFile extended_report.json --launchEndorsementFile launch_endorsement.json

## you an then copy the report and launch endorsmeents to a verifier and they can check it offline (the verifier can acquire the endorsements on their own too)
$ go run main.go --attest=false --extendedReportFile extended_report.json --launchEndorsementFile launch_endorsement.json
```

#### Debug Output

Just specify the `--debug` flag:

```bash
go run main.go --debug

- downloading AMD Certs [https://kdsintf.amd.com/vcek/v1/Milan/cert_chain]
- requesting extended report
reportData from guest c3174820fec9154498e3048006d80eb6df258fdfa2b8c78b025038bf83c557d515dd1aa482dbda821877d6f8206a24e81a975ce61d4c8d29b6ff475349f782b1
- reportData from attestation: c3174820fec9154498e3048006d80eb6df258fdfa2b8c78b025038bf83c557d515dd1aa482dbda821877d6f8206a24e81a975ce61d4c8d29b6ff475349f782b1
- Product Name: SEV_PRODUCT_MILAN
- Platform Info: 37
    SMT Enabled:             true
    TSME Enabled:            false
    ECC Enabled:             true
    RAPL Disabled:           false
    Ciphertext Hiding DRAM:  false
    Alias Check Complete:    true
    TIO Enabled:             false
- platform info value match;  expected [63657545843648], got [37]
- verified reportData values match;  expected [c3174820fec9154498e3048006d80eb6df258fdfa2b8c78b025038bf83c557d515dd1aa482dbda821877d6f8206a24e81a975ce61d4c8d29b6ff475349f782b1], got [c3174820fec9154498e3048006d80eb6df258fdfa2b8c78b025038bf83c557d515dd1aa482dbda821877d6f8206a24e81a975ce61d4c8d29b6ff475349f782b1]
- verified report measurement values match;  expected [f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28], got [f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28]
- hardwareID from attestation [037b486e8a0823801b0df3d634bbf1944de49fa848cc82a21f7f6163df046352e0e866bff4bef97f1fc06253c716e83ec8b669dcef7dfa1abc67d67a0c23c94a]
- attestation.Product.Name SEV_PRODUCT_MILAN- report.FamiliyID 00000000000000000000000000000000- TCB Version: {4 0 0 0 0 0 31 225}
- Attestation Policy: 110000000000000000
  VCEK from Attestation blSPL   4
  VCEK from Attestation teeSPL   0
  VCEK from Attestation snpSPL   31
  VCEK from Attestation spl4   0
  VCEK from Attestation spl5   0
  VCEK from Attestation spl6   0
  VCEK from Attestation spl7   0
  VCEK from Attestation ucodeSPL   225
- reading veck from attestation
  VCEK from Attestation Subject:    SEV-VCEK
  VCEK from Attestation Issuer:     SEV-Milan
  VCEK from Attestation Serial:     0
  VCEK from Attestation Certificate HardwareID   037b486e8a0823801b0df3d634bbf1944de49fa848cc82a21f7f6163df046352e0e866bff4bef97f1fc06253c716e83ec8b669dcef7dfa1abc67d67a0c23c94a
  VCEK from Attestation Certificate VersionID   0
  VCEK from Attestation Certificate ProductName   Milan-B0
  VCEK from Attestation Certificate blSPL   4
  VCEK from Attestation Certificate teeSPL   0
  VCEK from Attestation Certificate snpSPL   31
  VCEK from Attestation Certificate spl4   0
  VCEK from Attestation Certificate spl5   0
  VCEK from Attestation Certificate spl6   0
  VCEK from Attestation Certificate spl7   0
  VCEK from Attestation Certificate ucodeSPL   225
  VCEK from Attestation Certificate CSPID  
-  from Attestation Certificate 
 -----BEGIN CERTIFICATE-----
MIIFQzCCAvegAwIBAgIBADBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUA
oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwezEUMBIGA1UECwwL
RW5naW5lZXJpbmcxCzAJBgNVBAYTAlVTMRQwEgYDVQQHDAtTYW50YSBDbGFyYTEL
MAkGA1UECAwCQ0ExHzAdBgNVBAoMFkFkdmFuY2VkIE1pY3JvIERldmljZXMxEjAQ
BgNVBAMMCVNFVi1NaWxhbjAeFw0yNjExMDExNzM2NTVaFw0zMzExMDExNjM2NTVa
MHoxFDASBgNVBAsMC0VuZ2luZWVyaW5nMQswCQYDVQQGEwJVUzEUMBIGA1UEBwwL
U2FudGEgQ2xhcmExCzAJBgNVBAgMAkNBMR8wHQYDVQQKDBZBZHZhbmNlZCBNaWNy
byBEZXZpY2VzMREwDwYDVQQDDAhTRVYtVkNFSzB2MBAGByqGSM49AgEGBSuBBAAi
A2IABPB8AOrW4VqKsFuqaqVcq7VIEvjSmEv6NizkoUwPWtauyWNssl5GY7WvtKVR
8uY5L/FEsBxype/diUDSvsYh+uhxXQsUmkbfrc61SWdbOAj0Rs5LwzGd0Vj+u7F/
UcJutqOCARcwggETMBAGCSsGAQQBnHgBAQQDAgEAMBcGCSsGAQQBnHgBAgQKFghN
aWxhbi1CMDARBgorBgEEAZx4AQMBBAMCAQQwEQYKKwYBBAGceAEDAgQDAgEAMBEG
CisGAQQBnHgBAwQEAwIBADARBgorBgEEAZx4AQMFBAMCAQAwEQYKKwYBBAGceAED
BgQDAgEAMBEGCisGAQQBnHgBAwcEAwIBADARBgorBgEEAZx4AQMDBAMCAR8wEgYK
KwYBBAGceAEDCAQEAgIA4TBNBgkrBgEEAZx4AQQEQAN7SG6KCCOAGw3z1jS78ZRN
5J+oSMyCoh9/YWPfBGNS4Ohmv/S++X8fwGJTxxboPsi2adzvffoavGfWegwjyUow
QQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgIFAKEcMBoGCSqGSIb3DQEBCDAN
BglghkgBZQMEAgIFAKIDAgEwA4ICAQA8xXY+PYjXpK4X4V00VgbDlJUQ8dIOjuAP
GJ+hwV5MOdMWCwEMgGqHrWz8s5Ck8Qk8u3BVGdwneV79fbte153zE4Mgqoo2UGbW
TBArkJdlDCdVCz7urXc98QniTO1J5UMnHNM1aSVysrKKetWhYblMh08zzGOV9Ece
80AMd7/HaY+QHhFI94AorW/zQlFvxhyi60eFV7uJkwKJl+DRULsplfp0r6DWDN4r
IyQQL93a9AgYY/DEsSX+fvAg7J/kBwyMZEtE/ptp991UE1PMvOgfHYq57gLIRpuA
HxvU+sAZj3Kj+lUkpROFtTLfLrFQtUKQCQg4YWqRhnp10euOkiM96FG9FAiBQaIO
/fOEC27pCATfX7fOttbLHpksYHbiBqeiSrKVH/xwmVWAL+uMerI0q2JBerPJIHN6
VCXDgf3M+zk/sUvulYeYEdz//B6IeuRM/2w0G+B2xKa6C20gpyDaVtEhnqa3JPqx
Sta+4in5V+eUQxPtMKCX56ipwM0IHhzUmIVwB3kCCk7ObjxhGEqOCS6i86bJAq5U
mwkYVYf0rHkHSPes+fJoXE5Mq6Rg9srX7DB+/MzvTOGKCtLz9zbticNG25NULHGV
v8HC8qmjlN34Z82IzbUuhE/OsC2Cawgh1uOtoEmW4A1DIoGtecP7H71gPDFwd8ig
BpSYd5l/RQ==
-----END CERTIFICATE-----

- verified vceck was signed by AMD roots
- Signature Algo 1
- verified report was signed by vcek
- downloading launch endorsments from GCS: gs://gce_tcb_integrity/ovmf_x64_csm/sevsnp/f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28.binarypb
- launch Policy 458752 (1110000000000000000)- launch FamilyID f73a6949-e8f3-473b-9553-e40e056fa3a2- launch ImageID 3024be68-deb1-40a4-a0e3-e3afcc101097- guest policy matched: expected 196608, got 196608
guest policies from attestation
  ABIMajor: 0
  ABIMinor: 0
  CXLAllow: false
  CiphertextHiding: false
  Debug: false
  MemAES256XTS: false
  PageSwapDisable: false
  RAPLDis: false
  SMT: true
  SingleSocket: false
crosschecking uefi golend image measurments
- launch Measurement 16: 020755ea9321b7e610de08b2ef62e61d722e2ab578210915ab50fcb5325b42c9c6ccd20cbc34935b04330ab763747850
- launch Measurement 224: bb29ee46fccb47a39934112927c40d400d20681308fe07bdfbfdaf64009e7b375339055206537156179547016569965b
- launch Measurement 1: b2c1d130c7da6106c96001f8ffddafefa111ce6e393dd7b84b216b4d31d750ff31ac81858ece62fbe9c58a2f1d3d5fb5
- launch Measurement 4: 2279d213af547f03377a189d6e0c949eef1c2d1796eb276f2f75d3cbd97979a97d3884e01d9596b1c9303528c0de9f3b
- launch Measurement 2: f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28
- launch Measurement 24: d9347cf8ae01a3da41f38420f536643cf5f19d589e5d813118dd196d3cdbbc7f96f1ac01ae02604cc9ef4658aec6cfc9
- launch Measurement 48: a053cefb483e8eb4d155a970c5df7cb4e2755998a27ed3bb88edef078fb5d03f1e6173eb03d2d6f13e86a0e618d241ed
- launch Measurement 64: 34a5319bce06b5b88d4ce5ae8de0603eeca1db457433481683a8074215ebf7990f3b78ae343f79e3c5c749f66a21d9fe
- launch Measurement 96: 9668c0717232c90171e1c8d85d5cf51fc30686797d381adc784b07330749d9cdb431113f9035831ef3dff0f76889c3ea
- launch Measurement 240: 9cda1720276296760ab6c690896f29b221ac7e29817b48a74cfd7f63355dba96e45d4d9cdd4754bc3ca37ed9517f7632
- launch Measurement 112: fc3c1fd9f8a7afcb582ea503fb86b8f567d594d1b206185ed463d283bbb69598684c40c7804635f2c799e8cea9d4eaa3
- launch Measurement 32: adfbe5d1ad36f2c6976e22b7aea2e401ece62f491db82810a012c23c47383c1d9a071a90416f8e90e1150b7fef7b7365
- launch Measurement 8: 220f6fa4762fa8e267b73a29bdece0db966b1107b008ee3aa8d6c8c614723a26c8657f99ff1563926673d371515a0a2a
- launch Measurement 128: dfa465b1b3adaf0e9991a960b39be627b6bba6a0bee853d654ae311c4ee1bc03c1198fc5b6e20fb4b4781389b6bcc675
- launch Measurement 80: 3eaf1865a2f43d787b85f7c6c2b1e93965d4eac875f0b53db3905466a2b4d324aa4a3396d8cf47fd95c2b2ce630dff62
- UEFI from launch Endorsement 3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3
verifying uefi binary
- downloading UEFI from gs://gce_tcb_integrity/ovmf_x64_csm/3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3.fd
- UEFI hash 3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3
- UEFI hash matches expected value from golden image expected 3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3,  got 3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3
- download gcp tcb certs https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt
  GCE-cc-tcb-root_1 Subject:    GCE-cc-tcb-root
  GCE-cc-tcb-root_1 Issuer:     GCE-cc-tcb-root
  GCE-cc-tcb-root_1 Serial:     1
- verified cert from the golden image was issued by the GCE TCB Root
- verified golden image UEFI signature is valid
```

---

#### Verify UEFI Binary

Get the `384_BIT_MEASUREMENT` value from the report and retrive the binary GCE  specs from:

* `gs://gce_tcb_integrity/ovmf_x64_csm/sevsnp/384_BIT_MEASUREMENT.binarypb`

See [Verify a Confidential VM instance's UEFI binary](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware#verify-binary)

If you want to use low-level `protoc` to decode the binary protobuf:

```bash
gcloud storage cp  gs://gce_tcb_integrity/ovmf_x64_csm/sevsnp/f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28.binarypb .

git clone git clone https://github.com/google/gce-tcb-verifier.git

protoc --decode=cloud_vmm_proto.VMLaunchEndorsement gce-tcb-verifier/proto/endorsement.proto \
     < f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28.binarypb
 
protoc --decode_raw < f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28.binarypb 
```

---

### Certificates

Get the root and intermeidate certs for [Versioned Loaded Endorsement Key (VLEK) Certificate Definition](https://docs.amd.com/api/khub/documents/xQu~JcgP~f6ls6rVySZs3w/content)

• `VCEK (Versioned Chip Endorsement Key)` chain:
   `https://kdsintf.amd.com/vcek/v1/Milan/cert_chain`

• `VLEK (Versioned Loaded Endorsement Key)` chain:   
  `https://kdsintf.amd.com/vlek/v1/Milan/cert_chain`

#### VCEK

You can get the VCEK directly from the report or given the hardwareID and chip specs from:


from the report

```bash
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 0 (0x0)
        Signature Algorithm: rsassaPss        
        Hash Algorithm: sha384
        Mask Algorithm: mgf1 with sha384
         Salt Length: 0x30
        Trailer Field: 0x01 (default)
        Issuer: OU=Engineering, C=US, L=Santa Clara, ST=CA, O=Advanced Micro Devices, CN=SEV-Milan
        Validity
            Not Before: Nov  1 17:36:55 2026 GMT
            Not After : Nov  1 16:36:55 2033 GMT
        Subject: OU=Engineering, C=US, L=Santa Clara, ST=CA, O=Advanced Micro Devices, CN=SEV-VCEK
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    04:f0:7c:00:ea:d6:e1:5a:8a:b0:5b:aa:6a:a5:5c:
                    ab:b5:48:12:f8:d2:98:4b:fa:36:2c:e4:a1:4c:0f:
                    5a:d6:ae:c9:63:6c:b2:5e:46:63:b5:af:b4:a5:51:
                    f2:e6:39:2f:f1:44:b0:1c:72:a5:ef:dd:89:40:d2:
                    be:c6:21:fa:e8:71:5d:0b:14:9a:46:df:ad:ce:b5:
                    49:67:5b:38:08:f4:46:ce:4b:c3:31:9d:d1:58:fe:
                    bb:b1:7f:51:c2:6e:b6
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            1.3.6.1.4.1.3704.1.1: 
                ...
            1.3.6.1.4.1.3704.1.2: 
                ..Milan-B0
            1.3.6.1.4.1.3704.1.3.1: 
                ...
            1.3.6.1.4.1.3704.1.3.2: 
                ...
            1.3.6.1.4.1.3704.1.3.4: 
                ...
            1.3.6.1.4.1.3704.1.3.5: 
                ...
            1.3.6.1.4.1.3704.1.3.6: 
                ...
            1.3.6.1.4.1.3704.1.3.7: 
                ...
            1.3.6.1.4.1.3704.1.3.3: 
                ...
            1.3.6.1.4.1.3704.1.3.8: 
                ....
            1.3.6.1.4.1.3704.1.4: 
..4...M...H.....ac..cR..f.......bS...>..i..}...g.z.#.J
    Signature Algorithm: rsassaPss
    Signature Value:        
        Hash Algorithm: sha384
        Mask Algorithm: mgf1 with sha384
         Salt Length: 0x30
        Trailer Field: 0x01 (default)
        3c:c5:76:3e:3d:88:d7:a4:ae:17:e1:5d:34:56:06:c3:94:95:
        10:f1:d2:0e:8e:e0:0f:18:9f:a1:c1:5e:4c:39:d3:16:0b:01:
        0c:80:6a:87:ad:6c:fc:b3:90:a4:f1:09:3c:bb:70:55:19:dc:
        27:79:5e:fd:7d:bb:5e:d7:9d:f3:13:83:20:aa:8a:36:50:66:
        d6:4c:10:2b:90:97:65:0c:27:55:0b:3e:ee:ad:77:3d:f1:09:
        e2:4c:ed:49:e5:43:27:1c:d3:35:69:25:72:b2:b2:8a:7a:d5:
        a1:61:b9:4c:87:4f:33:cc:63:95:f4:47:1e:f3:40:0c:77:bf:
        c7:69:8f:90:1e:11:48:f7:80:28:ad:6f:f3:42:51:6f:c6:1c:
        a2:eb:47:85:57:bb:89:93:02:89:97:e0:d1:50:bb:29:95:fa:
        74:af:a0:d6:0c:de:2b:23:24:10:2f:dd:da:f4:08:18:63:f0:
        c4:b1:25:fe:7e:f0:20:ec:9f:e4:07:0c:8c:64:4b:44:fe:9b:
        69:f7:dd:54:13:53:cc:bc:e8:1f:1d:8a:b9:ee:02:c8:46:9b:
        80:1f:1b:d4:fa:c0:19:8f:72:a3:fa:55:24:a5:13:85:b5:32:
        df:2e:b1:50:b5:42:90:09:08:38:61:6a:91:86:7a:75:d1:eb:
        8e:92:23:3d:e8:51:bd:14:08:81:41:a2:0e:fd:f3:84:0b:6e:
        e9:08:04:df:5f:b7:ce:b6:d6:cb:1e:99:2c:60:76:e2:06:a7:
        a2:4a:b2:95:1f:fc:70:99:55:80:2f:eb:8c:7a:b2:34:ab:62:
        41:7a:b3:c9:20:73:7a:54:25:c3:81:fd:cc:fb:39:3f:b1:4b:
        ee:95:87:98:11:dc:ff:fc:1e:88:7a:e4:4c:ff:6c:34:1b:e0:
        76:c4:a6:ba:0b:6d:20:a7:20:da:56:d1:21:9e:a6:b7:24:fa:
        b1:4a:d6:be:e2:29:f9:57:e7:94:43:13:ed:30:a0:97:e7:a8:
        a9:c0:cd:08:1e:1c:d4:98:85:70:07:79:02:0a:4e:ce:6e:3c:
        61:18:4a:8e:09:2e:a2:f3:a6:c9:02:ae:54:9b:09:18:55:87:
        f4:ac:79:07:48:f7:ac:f9:f2:68:5c:4e:4c:ab:a4:60:f6:ca:
        d7:ec:30:7e:fc:cc:ef:4c:e1:8a:0a:d2:f3:f7:36:ed:89:c3:
        46:db:93:54:2c:71:95:bf:c1:c2:f2:a9:a3:94:dd:f8:67:cd:
        88:cd:b5:2e:84:4f:ce:b0:2d:82:6b:08:21:d6:e3:ad:a0:49:
        96:e0:0d:43:22:81:ad:79:c3:fb:1f:bd:60:3c:31:70:77:c8:
        a0:06:94:98:77:99:7f:45
```

from the url

* `curl -s -o VCEK.der "https://amd.com{product_name}/{hwID}?blSPL={bl}&teeSPL={tee}&snpSPL={snp}&ucodeSPL={ucode}"`

in this case it was:

```bash
$ curl -s "https://kdsintf.amd.com/vcek/v1/Milan/037b486e8a0823801b0df3d634bbf1944de49fa848cc82a21f7f6163df046352e0e866bff4bef97f1fc06253c716e83ec8b669dcef7dfa1abc67d67a0c23c94a?blSPL=4&teeSPL=0&snpSPL=31&ucodeSPL=225" -o  VCEK.der 

$ openssl x509 -in VCEK.der  -text -noout

Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            7c:73:a2:4b:7a:a2:72:58:36:5c:e5:2e:dd:be:60:52:22:e2:07:d2
        Signature Algorithm: rsassaPss        
        Hash Algorithm: sha384
        Mask Algorithm: mgf1 with sha384
         Salt Length: 0x30
        Trailer Field: 0x01 (default)
        Issuer: OU=Engineering, C=US, L=Santa Clara, ST=CA, O=Advanced Micro Devices, CN=SEV-Milan
        Validity
            Not Before: Nov 23 05:25:35 2026 GMT
            Not After : Nov 23 05:25:35 2033 GMT
        Subject: OU=Engineering, C=US, L=Santa Clara, ST=CA, O=Advanced Micro Devices, CN=SEV-VCEK
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    04:f0:7c:00:ea:d6:e1:5a:8a:b0:5b:aa:6a:a5:5c:
                    ab:b5:48:12:f8:d2:98:4b:fa:36:2c:e4:a1:4c:0f:
                    5a:d6:ae:c9:63:6c:b2:5e:46:63:b5:af:b4:a5:51:
                    f2:e6:39:2f:f1:44:b0:1c:72:a5:ef:dd:89:40:d2:
                    be:c6:21:fa:e8:71:5d:0b:14:9a:46:df:ad:ce:b5:
                    49:67:5b:38:08:f4:46:ce:4b:c3:31:9d:d1:58:fe:
                    bb:b1:7f:51:c2:6e:b6
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            1.3.6.1.4.1.3704.1.1: 
                ...
            1.3.6.1.4.1.3704.1.2: 
                ..Milan-B0
            1.3.6.1.4.1.3704.1.3.1: 
                ...
            1.3.6.1.4.1.3704.1.3.2: 
                ...
            1.3.6.1.4.1.3704.1.3.4: 
                ...
            1.3.6.1.4.1.3704.1.3.5: 
                ...
            1.3.6.1.4.1.3704.1.3.6: 
                ...
            1.3.6.1.4.1.3704.1.3.7: 
                ...
            1.3.6.1.4.1.3704.1.3.3: 
                ...
            1.3.6.1.4.1.3704.1.3.8: 
                ....
            1.3.6.1.4.1.3704.1.4: 
..4...M...H.....ac..cR..f.......bS...>..i..}...g.z.#.J
    Signature Algorithm: rsassaPss
    Signature Value:        
        Hash Algorithm: sha384
        Mask Algorithm: mgf1 with sha384
         Salt Length: 0x30
        Trailer Field: 0x01 (default)
        18:8f:85:d3:62:be:f5:ef:2f:b6:ac:13:43:88:ad:5c:70:08:
        8c:ee:7c:16:2a:7d:e9:2d:e8:77:5e:6c:50:16:91:a0:17:25:
        4f:de:03:43:f1:54:1c:bb:60:59:5b:e9:62:07:06:b3:e5:57:
        41:3a:f4:af:f1:ba:cb:43:5b:50:4c:ef:79:e2:48:e9:46:09:
        b3:12:95:e2:63:c5:65:f9:c6:17:2b:55:16:9c:e9:72:c6:de:
        b4:7a:c1:d6:05:83:8b:ec:e4:c4:9e:37:c6:92:83:a2:df:f1:
        55:e3:3d:c0:de:ef:be:18:0f:27:40:28:af:5a:91:4b:2b:df:
        4c:f2:6c:f0:1e:23:e2:3b:ba:a8:be:b1:c8:fd:19:45:f4:d7:
        7c:88:00:dc:f8:57:d1:4a:55:bd:e7:04:10:35:25:51:f2:ac:
        94:bb:a0:36:18:15:77:65:d0:85:b7:0a:2f:12:d5:d7:3a:0d:
        5f:23:38:50:08:b2:75:6b:31:bc:62:df:22:c5:33:ff:26:23:
        2a:03:48:be:d2:59:a0:28:d2:f3:da:7a:76:39:3a:79:b9:f2:
        7f:a7:e7:5c:5b:b2:58:3f:e1:cd:58:e2:55:58:3a:79:7c:1c:
        7d:7b:20:9e:7d:20:c8:34:0f:6b:c8:20:64:ff:8d:3d:28:e0:
        58:fa:ad:ad:67:d2:2e:0a:64:65:53:db:75:d6:e1:6d:84:25:
        6f:51:66:6a:e3:83:f5:e8:53:26:eb:57:12:46:1e:6c:40:e8:
        36:f1:1c:f8:0d:00:d1:11:f2:08:d9:64:cd:59:04:1e:71:27:
        3a:2a:8c:19:06:b3:51:03:f5:e7:46:56:9c:bd:e5:28:d0:bb:
        fe:75:97:78:3d:ff:39:10:fb:5f:df:42:2e:ef:8a:ae:2b:9c:
        1c:5e:84:bb:da:66:ff:ba:87:1c:fb:c1:18:82:b9:11:f8:17:
        5e:4a:f3:24:fc:2b:53:3c:1e:c3:1b:01:a6:5d:06:08:48:04:
        39:82:ad:ae:72:dc:91:63:74:62:ce:8b:34:45:29:63:d7:e2:
        e5:bb:83:e0:11:02:12:2f:5c:1c:c7:5c:4c:50:2e:1c:60:cd:
        90:bd:40:2a:8c:e0:66:3c:14:71:ab:7e:91:12:53:25:f0:eb:
        54:7d:2f:75:65:29:b6:90:1c:b1:cd:04:bd:9b:f1:e3:bf:02:
        2a:d2:2d:2b:91:f5:94:46:28:34:6c:60:82:9b:e1:d5:bb:2d:
        3a:95:c3:2d:0d:ae:d5:67:3b:07:53:5f:36:94:1d:32:d6:2f:
        29:37:af:97:c3:7a:c1:13:69:da:3b:d9:15:d2:48:a0:de:7b:
        6b:8f:a8:ae:a9:56:b9:19
```


#### AMD Root and Intermediate

Get the AMD root

```bash
curl -s -o vcek_cert_chain.pem "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain"
```

#### GCE TCB Root

Get the GCE TCB Root

```bash
wget https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt
```

### Using SNP-Guest

if you want to use snp-guest to cross-check

```bash
 curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
 . "$HOME/.cargo/env"

git clone https://github.com/virtee/snpguest.git
cd snpguest
cargo build --release

cp ~/snpguest/target/release/snpguest ./
./snpguest report attestation-report.bin request-data.bin --random --vmpl 0

mkdir -p certs
./snpguest fetch ca pem certs --report attestation-report.bin
./snpguest fetch vcek pem certs attestation-report.bin
```


```bash
./snpguest display report attestation-report.bin

Attestation Report:

Version:                      5

Guest SVN:                    0

Guest Policy (0x30000):
  ABI Major:     0
  ABI Minor:     0
  SMT Allowed:   true
  Migrate MA:    false
  Debug Allowed: false
  Single Socket: false
  CXL Allowed:   false
  AEX 256 XTS:   false
  RAPL Allowed:  false
  Ciphertext hiding: false
  Page Swap Disable: false

Family ID:
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00

Image ID:
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00

VMPL:                         0

Signature Algorithm:          1

Current TCB:

TCB Version:
  Microcode:   225
  SNP:         31
  TEE:         0
  Boot Loader: 4
  FMC:         None

Platform Info (37):
  SMT Enabled:               true
  TSME Enabled:              false
  ECC Enabled:               true
  RAPL Disabled:             false
  Ciphertext Hiding Enabled: false
  Alias Check Complete:      true
  SEV-TIO Enabled:           false

Key Information:
    author key enabled: false
    mask chip key:      false
    signing key:        vcek

Report Data:
57 42 B9 55 18 27 C4 F6 DC 02 CC FA A0 EA E4 8D
B2 35 2E 25 6F 84 E2 E2 21 5E 0E 78 C2 C0 AD D6
2E 34 F6 47 60 F4 B2 6C 24 73 89 F3 DF 96 11 E3
6C C3 BA D0 E1 81 01 4A 91 73 A8 02 3E 2A E9 32

Measurement:
F6 79 00 85 1E 25 A3 78 F0 4B 4D 4B 5F 1E A4 41
0C 11 DE B7 4E 97 DD CC 7E 33 63 A3 3F 6E 1D BB
78 80 D3 04 00 53 87 BC 98 E9 CB DC EE C4 EA 28

Host Data:
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00

ID Key Digest:
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00

Author Key Digest:
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00

Report ID:
66 6E 15 19 AA F7 50 39 53 16 2B 39 FA 02 4B 11
0B 22 D7 C6 63 15 FA 50 6E A4 81 AC B5 94 99 42

Report ID Migration Agent:
FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF
FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF

Reported TCB:

TCB Version:
  Microcode:   225
  SNP:         31
  TEE:         0
  Boot Loader: 4
  FMC:         None

CPUID Family ID:              25

CPUID Model ID:               1

CPUID Stepping:               1

Chip ID:
03 7B 48 6E 8A 08 23 80 1B 0D F3 D6 34 BB F1 94
4D E4 9F A8 48 CC 82 A2 1F 7F 61 63 DF 04 63 52
E0 E8 66 BF F4 BE F9 7F 1F C0 62 53 C7 16 E8 3E
C8 B6 69 DC EF 7D FA 1A BC 67 D6 7A 0C 23 C9 4A

Committed TCB:

TCB Version:
  Microcode:   225
  SNP:         31
  TEE:         0
  Boot Loader: 4
  FMC:         None

Current Version:              1.58.3

Committed Version:            1.58.3

Launch TCB:

TCB Version:
  Microcode:   225
  SNP:         31
  TEE:         0
  Boot Loader: 4
  FMC:         None

Launch Mitigation Vector:     4075

Current Mitigation Vector:    4075

Current ETCB:

None

Launch ETCB:

None

Committed ETCB:

None

Signature:
  R:
70 30 25 EF 55 35 ED 0E 07 7A 16 36 60 56 67 7C
BD 19 53 C7 AD FE 3A 85 CB FE B5 98 3D 68 62 FC
AA 24 35 40 69 A7 31 56 3C F3 1D 0E FF 3E E1 A3
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00
  S:
4B 9B 86 94 13 43 3C D2 55 67 F6 0B 5C 45 76 B7
83 35 53 31 26 91 74 3A F4 23 B0 61 41 62 A0 05
7F CD C6 82 C2 F1 95 80 55 33 05 21 42 BF 87 7E
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00

### TO VERIFY

./snpguest verify attestation --report-data "0x$(xxd -p -c 256 request-data.bin)" certs attestation-report.bin
    Reported TCB Boot Loader from certificate matches the attestation report.
    Reported TCB TEE from certificate matches the attestation report.
    Reported TCB SNP from certificate matches the attestation report.
    Reported TCB Microcode from certificate matches the attestation report.
    Chip ID from certificate matches the attestation report.
    VEK signed the Attestation Report!
    Report Data verified successfully.
```

