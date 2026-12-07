package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"cloud.google.com/go/storage"
	tcbpb "github.com/google/gce-tcb-verifier/proto/endorsement"
	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/client"
	"github.com/google/go-sev-guest/kds"
	sevsnppb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/uuid"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var (
	downloadAMDCerts       = flag.Bool("downloadAMDCerts", true, "Download AMD Root Certs (default: true)")
	debug                  = flag.Bool("debug", false, "debug output (default: false)")
	amdRootPEMFile         = flag.String("amdRootPEMFile", "", "Path to the AMD Root PEM")
	amdIntermediatePEMFile = flag.String("amdIntermediatePEMFile", "", "Path to the AMD Intermediate PEM")
	amdCertURL             = flag.String("amdCertURL", "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain", "AMD Cert chain URL")
	reportData             = flag.String("reportData", "c3174820fec9154498e3048006d80eb6df258fdfa2b8c78b025038bf83c557d515dd1aa482dbda821877d6f8206a24e81a975ce61d4c8d29b6ff475349f782b1", "report data to for attestation")
	extendedReportFile     = flag.String("extendedReportFile", "", "Write the extended report to a file")
	launchEndorsementFile  = flag.String("launchEndorsementFile", "launch_endorsement.json", "Write the launcendorsement to a file")
	attest                 = flag.Bool("attest", true, "Perform attestation and Verify;  if false, just verify (default: true)")

	downloadChipCert = flag.Bool("downloadChipCert", false, "Download the chip cert from AMD (default: false)")

	expectedAttestationMeasurment = flag.String("expectedAttestationMeasurment", "f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28", "expected Measurment from attestation report")
	expectedPlatformInfoValue     = flag.Int("expectedPlatformInfoValue", 37, "Expected platform Info (default 196608 = 0x25)")

	downloadLaunchEndoresements = flag.Bool("downloadLaunchEndoresements", true, "download the launch endorsements (default: true)")
	endorsmentMeasurments       = flag.String("endorsmentMeasurments", "", "launch endorsement  measurments (increasing order, comma separated)")
	guestPolicyValue            = flag.Int("guestPolicyValue", 196608, "Guest Policy value to expect (default 196608 = 0x30000)")

	downloadUEFI = flag.Bool("downloadUEFI", true, "download GCE UEFI binary) (default: true)")
	uefiFile     = flag.String("uefiFile", "", "Path to the uefi binary")

	downloadTCBCerts = flag.Bool("downloadTCBCerts", true, "Download GCP Root Certs (default: true)")
	gcpTCBCertURL    = flag.String("gcpTCBCertURL", "https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt", "THe TCP CA used by goole")
	gcpTCBCertFIle   = flag.String("gcpTCBCertFile", "", "The TCP CA used by goole (der format)")

	// Table10: https://docs.amd.com/api/khub/documents/U5H~LHvkigTowyppBkpyrA/content

	versionOID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 1}
	productNameOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 2}
	blSPLOID       = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 1}
	teeSPLOID      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 2}
	spl4SPLOID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 4}
	spl5SPLOID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 5}
	spl6SPLOID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 6}
	spl7SPLOID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 7}
	snpSPLOID      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 3}
	ucodeSPOLOID   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 8}
	cspIDSPLOID    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 5}
	hardwareOID    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}
)

const (
	GCEFwCertGUID = "9f4116cd-c503-4f5a-8f6f-fb68882f4ce2"
)

func main() {

	flag.Parse()

	// 1. download or locally read AMD root and intermediate CA
	var amdRoots, amdIntermediates *x509.CertPool
	if *downloadAMDCerts {

		fmt.Printf("- downloading AMD Certs [%s]\n", *amdCertURL)

		resp, err := http.Get(*amdCertURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to fetch URL: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "unexpected HTTP status: %s\n", resp.Status)
			os.Exit(1)
		}

		pemBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read response body: %v\n", err)
			os.Exit(1)
		}

		// 2. Loop through all PEM blocks in the bundle
		var certs []*x509.Certificate
		for len(pemBytes) > 0 {
			var block *pem.Block
			block, pemBytes = pem.Decode(pemBytes)
			if block == nil {
				break // No more valid PEM blocks found
			}

			// Skip non-certificate blocks (e.g., private keys or CRLs)
			if block.Type != "CERTIFICATE" {
				continue
			}

			// 3. Parse the X.509 certificate
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to parse certificate: %v", err)
				os.Exit(1)
			}
			certs = append(certs, cert)
		}

		if len(certs) == 0 {
			fmt.Fprintf(os.Stderr, "no valid certificates found in PEM bundle")
			os.Exit(1)
		}

		for _, cert := range certs {
			if cert.IsCA {
				isSameEntity := bytes.Equal(cert.RawSubject, cert.RawIssuer)
				isSelfSigned := isSameEntity && cert.CheckSignatureFrom(cert) == nil
				if isSelfSigned {
					amdRoots = x509.NewCertPool()
					amdRoots.AddCert(cert)
				} else {
					amdIntermediates = x509.NewCertPool()
					amdIntermediates.AddCert(cert)
				}
			}
		}

	} else {
		fmt.Println("- loading local AMD certificates")
		if *amdRootPEMFile == "" || *amdIntermediatePEMFile == "" {
			fmt.Fprintf(os.Stderr, "Both --amdRootPEMFile and --amdIntermediatePEMFile must be specified or set --downloadAMDCerts=true")
			os.Exit(1)
		}
		var err error
		amdRootPEM, err := os.ReadFile(*amdRootPEMFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading amdRoot %v\n", err)
			os.Exit(1)
		}
		amdIntermediatePEM, err := os.ReadFile(*amdIntermediatePEMFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading amdIntermediate %v\n", err)
			os.Exit(1)
		}

		amdRoots = x509.NewCertPool()
		if !amdRoots.AppendCertsFromPEM([]byte(amdRootPEM)) {
			fmt.Fprintf(os.Stderr, "failed to parse CA certificate")
			os.Exit(1)

		}

		amdIntermediates = x509.NewCertPool()
		if !amdIntermediates.AppendCertsFromPEM([]byte(amdIntermediatePEM)) {
			fmt.Fprintf(os.Stderr, "failed to parse CA certificate")
			os.Exit(1)
		}
	}

	reportDataFull, err := hex.DecodeString(*reportData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "reportData not valid hex: %v", err)
		os.Exit(1)
	}
	if len(reportDataFull) > 64 {
		fmt.Fprintf(os.Stderr, "Report data must be less than 64 bytes")
		os.Exit(1)
	}

	var reportDataBytes [64]byte
	copy(reportDataBytes[:], reportDataFull)

	attestation := &sevsnppb.Attestation{}
	if *attest {
		fmt.Println("- requesting extended report")

		// 2. make and extended report request using user-supplied 'reportData'
		device, err := client.OpenDevice()
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to open sev-guest device: %v", err)
			os.Exit(1)
		}
		defer device.Close()

		if *debug {
			fmt.Fprintf(os.Stdout, "- reportData from guest %s\n", *reportData)
		}

		provider := &client.LinuxIoctlQuoteProvider{}
		attestation, err = client.GetQuoteProto(provider, reportDataBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to get extended report: %v", err)
			os.Exit(1)
		}

		if *debug {
			// just print the report data we sent in just to check, these should ofcourse match
			fmt.Fprintf(os.Stdout, "- reportData from attestation: %s\n", hex.EncodeToString(attestation.GetReport().GetReportData()))
		}

		jsonBytes, err := protojson.Marshal(attestation)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to marshal proto to JSON: %v", err)
			os.Exit(1)
		}

		if *extendedReportFile != "" {
			fmt.Printf("- writing extended report to [%s]\n", *extendedReportFile)

			err = os.WriteFile(*extendedReportFile, jsonBytes, 0644)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed to write JSON to file: %v", err)
				os.Exit(1)
			}
		}

	} else {
		fmt.Printf("- reading attestation from file [%s]\n", *extendedReportFile)
		af, err := os.ReadFile(*extendedReportFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to get extended report: %v", err)
			os.Exit(1)
		}

		err = protojson.Unmarshal(af, attestation)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed unmarshall json attestation proto %v", err)
			os.Exit(1)
		}
	}

	platformInfo := attestation.GetReport().GetPlatformInfo()
	fmt.Printf("- Product Name: %s\n", attestation.GetProduct().GetName().String())
	fmt.Printf("- Platform Info: %d\n", platformInfo)
	pinfo, err := abi.ParseSnpPlatformInfo(platformInfo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed parse platform Info %v", err)
		os.Exit(1)
	}
	fmt.Printf("    SMT Enabled:             %t\n", pinfo.SMTEnabled)
	fmt.Printf("    TSME Enabled:            %t\n", pinfo.TSMEEnabled)
	fmt.Printf("    ECC Enabled:             %t\n", pinfo.ECCEnabled)
	fmt.Printf("    RAPL Disabled:           %t\n", pinfo.RAPLDisabled)
	fmt.Printf("    Ciphertext Hiding DRAM:  %t\n", pinfo.CiphertextHidingDRAMEnabled)
	fmt.Printf("    Alias Check Complete:    %t\n", pinfo.AliasCheckComplete)
	fmt.Printf("    TIO Enabled:             %t\n", pinfo.TIOEnabled)

	si, err := abi.ParseSignerInfo(attestation.GetReport().GetSignerInfo())
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed parse signer Info %v", err)
		os.Exit(1)
	}
	fmt.Printf("- Signer Info: %d\n", attestation.GetReport().GetSignerInfo())
	fmt.Printf("    MaskChipKey:             %t\n", si.MaskChipKey)
	fmt.Printf("    AuthorKeyEn:            %v\n", si.AuthorKeyEn)
	fmt.Printf("    SigningKey:             %v\n", si.SigningKey)

	if *expectedPlatformInfoValue != int(platformInfo) {
		fmt.Fprintf(os.Stderr, "PlatformINfo mismatch, expected [%d], got [%d]", *expectedPlatformInfoValue, platformInfo)
		os.Exit(1)
	}
	fmt.Printf("- platform info value match;  expected [%d], got [%d]\n", *expectedPlatformInfoValue, platformInfo)

	// 3 verify the reportData sent in is included in the report
	if !bytes.Equal(attestation.GetReport().GetReportData(), reportDataBytes[:]) {
		fmt.Fprintf(os.Stderr, "Report data mismatch, expected [%s], got [%s]", hex.EncodeToString(reportDataBytes[:]), hex.EncodeToString(attestation.GetReport().GetReportData()))
		os.Exit(1)
	}
	fmt.Printf("- verified reportData values match;  expected [%s], got [%s]\n", hex.EncodeToString(reportDataBytes[:]), hex.EncodeToString(attestation.GetReport().GetReportData()))

	// 4. Extract the measurement from the report and verify the value is what the user expects
	report := attestation.GetReport()
	measurement := report.GetMeasurement()

	fmt.Printf("- reportID: %s\n", hex.EncodeToString(report.GetReportId()))

	// check if the measurement from the report matches what we want from the commandline
	if hex.EncodeToString(measurement) != *expectedAttestationMeasurment {
		fmt.Fprintf(os.Stderr, "Expected measurment failure, expected [%s], got [%s]", *expectedAttestationMeasurment, hex.EncodeToString(measurement))
		os.Exit(1)
	}
	// Cryptographic digest of the guest's initial memory pages and page types loaded before execution (such as firmware, kernel, initrd).
	fmt.Printf("- verified report measurement values match;  expected [%s], got [%s]\n", *expectedAttestationMeasurment, hex.EncodeToString(measurement))
	fmt.Printf("- hardwareID from attestation [%s]\n", hex.EncodeToString(attestation.GetReport().GetChipId()))

	// 5. Extract the TCBVersion values from the report
	v0 := kds.DecomposeTCBVersion(kds.TCBVersion(report.GetCurrentTcb()))
	if *debug {
		// now print the product name attestation.Product.Name SEV_PRODUCT_MILAN
		fmt.Printf("- attestation.Product.Name %s", attestation.Product.Name)

		fmt.Printf("- report.FamiliyID %s", hex.EncodeToString(report.GetFamilyId()))

		// print the hardware ID, and TCB specs; we'll need these if we want to download
		// the VCEK certificate for the chip
		fmt.Printf("- TCB Version: %v\n", v0)
		fmt.Printf("- Attestation Policy: %b\n", attestation.GetReport().GetPolicy())

		if *debug {
			fmt.Printf("  VCEK from Attestation blSPL   %d\n", v0.BlSpl)
			fmt.Printf("  VCEK from Attestation teeSPL   %d\n", v0.TeeSpl)
			fmt.Printf("  VCEK from Attestation snpSPL   %d\n", v0.SnpSpl)
			fmt.Printf("  VCEK from Attestation spl4   %d\n", v0.Spl4)
			fmt.Printf("  VCEK from Attestation spl5   %d\n", v0.Spl5)
			fmt.Printf("  VCEK from Attestation spl6   %d\n", v0.Spl6)
			fmt.Printf("  VCEK from Attestation spl7   %d\n", v0.Spl7)
			fmt.Printf("  VCEK from Attestation ucodeSPL   %d\n", v0.UcodeSpl)
		}
	}

	// the following downloads the VCEK from AMD
	//  i'm leaving this as a comment since w'ere acquiring the vcek from the attestation alone
	//  note the x509's from the url and attestation are different but the public keys for verification will
	//  be the same for the amd chip w'ere using

	var chipcert *x509.Certificate
	if *downloadChipCert {

		vcekURL := fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/Milan/%s?blSPL=%d&teeSPL=%d&snpSPL=%d&ucodeSPL=%d", hex.EncodeToString(attestation.Report.ChipId), v0.BlSpl, v0.TeeSpl, v0.SnpSpl, v0.UcodeSpl)

		fmt.Printf("- download vcek from  URL %s\n", vcekURL)

		vcekresp, err := http.Get(vcekURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Request failed: %v", err)
			os.Exit(1)
		}
		defer vcekresp.Body.Close()

		if vcekresp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "Unexpected status code: %d", vcekresp.StatusCode)
			os.Exit(1)
		}

		vcekderBytes, err := io.ReadAll(vcekresp.Body)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to read body: %v", err)
			os.Exit(1)
		}

		chipcert, err = x509.ParseCertificate(vcekderBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to parse certificate: %v", err)
			os.Exit(1)
		}

	} else {
		// now get the VCEK from the attestation, the cert will be different
		// but the public keys will be the same as we got from the URL
		fmt.Println("- reading veck from attestation")
		certChain := attestation.GetCertificateChain()

		// extract the VCEK from the attestation
		chipcert, err = x509.ParseCertificate(certChain.GetVcekCert())
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to parse certificate: %v", err)
			os.Exit(1)
		}
	}

	// 7. Parse and validate VCEK

	var versionID int
	var productName string
	var blSPL int
	var teeSPL int
	var snpSPL int
	var ucodeSPL int
	var cspIDSPL string
	var hardwareID []byte
	var spl4 int
	var spl5 int
	var spl6 int
	var spl7 int
	for _, ext := range chipcert.Extensions {
		if ext.Id.Equal(versionOID) {
			_, err := asn1.Unmarshal(ext.Value, &versionID)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(productNameOID) {
			_, err := asn1.Unmarshal(ext.Value, &productName)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(blSPLOID) {
			_, err := asn1.Unmarshal(ext.Value, &blSPL)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(teeSPLOID) {
			_, err := asn1.Unmarshal(ext.Value, &teeSPL)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(spl4SPLOID) {
			_, err := asn1.Unmarshal(ext.Value, &spl4)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(spl5SPLOID) {
			_, err := asn1.Unmarshal(ext.Value, &spl5)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(spl6SPLOID) {
			_, err := asn1.Unmarshal(ext.Value, &spl6)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(spl7SPLOID) {
			_, err := asn1.Unmarshal(ext.Value, &spl7)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(snpSPLOID) {
			_, err := asn1.Unmarshal(ext.Value, &snpSPL)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(ucodeSPOLOID) {
			_, err := asn1.Unmarshal(ext.Value, &ucodeSPL)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(cspIDSPLOID) {
			_, err := asn1.Unmarshal(ext.Value, &cspIDSPL)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to unmarshal: %v", err)
				os.Exit(1)
			}
		} else if ext.Id.Equal(hardwareOID) {
			hardwareID = ext.Value
		} else {
			if *debug {
				fmt.Printf("Skipping OID extension %s", ext.Id)
			}
		}
	}

	if *debug {
		fmt.Printf("  VCEK from Attestation Subject:    %s\n", chipcert.Subject.CommonName)
		fmt.Printf("  VCEK from Attestation Issuer:     %s\n", chipcert.Issuer.CommonName)
		fmt.Printf("  VCEK from Attestation Serial:     %s\n", chipcert.SerialNumber)
		fmt.Printf("  VCEK from Attestation Certificate HardwareID   %s\n", hex.EncodeToString(hardwareID))
		fmt.Printf("  VCEK from Attestation Certificate VersionID   %d\n", versionID)
		fmt.Printf("  VCEK from Attestation Certificate ProductName   %s\n", productName)
		fmt.Printf("  VCEK from Attestation Certificate blSPL   %d\n", blSPL)
		fmt.Printf("  VCEK from Attestation Certificate teeSPL   %d\n", teeSPL)
		fmt.Printf("  VCEK from Attestation Certificate snpSPL   %d\n", snpSPL)
		fmt.Printf("  VCEK from Attestation Certificate spl4   %d\n", spl4)
		fmt.Printf("  VCEK from Attestation Certificate spl5   %d\n", spl5)
		fmt.Printf("  VCEK from Attestation Certificate spl6   %d\n", spl6)
		fmt.Printf("  VCEK from Attestation Certificate spl7   %d\n", spl7)
		fmt.Printf("  VCEK from Attestation Certificate ucodeSPL   %d\n", ucodeSPL)
		fmt.Printf("  VCEK from Attestation Certificate CSPID  %s\n", cspIDSPL)
	}

	if v0.BlSpl != uint8(blSPL) {
		fmt.Fprintf(os.Stderr, "BLSPL  from Certificate [%d] does not match attestation [%d]", blSPL, v0.BlSpl)
		os.Exit(1)
	}

	if v0.TeeSpl != uint8(teeSPL) {
		fmt.Fprintf(os.Stderr, "TEESPL  from Certificate [%d] does not match attestation [%d]", teeSPL, v0.TeeSpl)
		os.Exit(1)
	}

	if v0.SnpSpl != uint8(snpSPL) {
		fmt.Fprintf(os.Stderr, "SNPSPL  from Certificate [%d] does not match attestation [%d]", snpSPL, v0.SnpSpl)
		os.Exit(1)
	}
	if v0.UcodeSpl != uint8(ucodeSPL) {
		fmt.Fprintf(os.Stderr, "ucode  from Certificate [%d] does not match attestation [%d]", ucodeSPL, v0.UcodeSpl)
		os.Exit(1)
	}
	if v0.Spl4 != uint8(spl4) {
		fmt.Fprintf(os.Stderr, "spl4  from Certificate [%d] does not match attestation [%d]", spl4, v0.Spl4)
		os.Exit(1)
	}
	if v0.Spl5 != uint8(spl5) {
		fmt.Fprintf(os.Stderr, "spl5  from Certificate [%d] does not match attestation [%d]", spl5, v0.Spl5)
		os.Exit(1)
	}
	if v0.Spl6 != uint8(spl6) {
		fmt.Fprintf(os.Stderr, "spl6  from Certificate [%d] does not match attestation [%d]", spl6, v0.Spl6)
		os.Exit(1)
	}
	if v0.Spl7 != uint8(spl7) {
		fmt.Fprintf(os.Stderr, "spl7  from Certificate [%d] does not match attestation [%d]", spl7, v0.Spl7)
		os.Exit(1)
	}
	if !bytes.Equal(hardwareID, attestation.GetReport().GetChipId()) {
		fmt.Fprintf(os.Stderr, "ChipID  from Certificate [%s] does not match attestation [%s]", hex.EncodeToString(attestation.GetReport().GetChipId()), hex.EncodeToString(hardwareID))
		os.Exit(1)
	}

	// 8. Verify the chipCertificate is signed by the AMD roots and Intermediate
	pubKey, ok := chipcert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		fmt.Fprintf(os.Stderr, "not an ECDSA public key")
		os.Exit(1)
	}

	pemBlock := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: chipcert.Raw,
	}

	if *debug {
		fmt.Printf("-  from Attestation Certificate \n %s\n", string(pem.EncodeToMemory(pemBlock)))
	}

	// now verify either the downloaded VCEK  cert or the one from the attestation
	// use the amd roots and intermediate to do that
	//  in the following, we're using the attestation cert

	amdopts := x509.VerifyOptions{
		Roots:         amdRoots,
		Intermediates: amdIntermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	// verify VCEK  is signed by the amdRoot and intermediates
	if _, err := chipcert.Verify(amdopts); err != nil {
		fmt.Fprintf(os.Stderr, "certificate verification failed: %v", err)
		os.Exit(1)
	}
	fmt.Println("- verified vceck was signed by AMD roots")

	// 9. Extract the signature and the signedcomponent from the report and verify it was signed by the chipcert
	// now we need to verify the actual attestation was signed by the VCEK
	// to do that we need to extract the signature from the report
	// Note: AMD SEV-SNP stores R and S in little-endian format (72 bytes each, padded)
	// AMD SEV-SNP stores R at [0:72] and S at [72:144] in little-endian format
	rsignature := report.GetSignature()
	rr := abi.AmdBigInt(rsignature[0:72])
	rs := abi.AmdBigInt(rsignature[72:144])

	// now verify the signature using the public key and sha hash of the attestation signed part
	// get the report data and extract just the bytes
	rdata := report.GetReportData()
	raw, err := abi.ReportToAbiBytes(report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to get extended report raw: %v", err)
		os.Exit(1)
	}

	if *debug {
		fmt.Printf("- Signature Algo %d\n", report.GetSignatureAlgo())
	}

	// get the bit that was signed
	rdata = abi.SignedComponent(raw)

	// hash it and verify it was singed by the AMD chip
	rhashed := sha512.Sum384(rdata)
	valid := ecdsa.Verify(pubKey, rhashed[:], rr, rs)
	if !valid {
		fmt.Fprintf(os.Stderr, "Report Verification failed: %v", err)
		os.Exit(1)
	}

	fmt.Println("- verified report was signed by vcek")

	/// ******************************************

	// 11. Acquire the launch endoresment either from the report or from Google Cloud Storage

	// the url of the GCE TCB at a url based on the measurement from the atteestation here
	// https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware#retrieve_launch_endorsements_with_your_own_tools
	//gs://gce_tcb_integrity/ovmf_x64_csm/sevsnp/f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28.binarypb .

	var launchEndorsementBytes []byte

	// either download the endorsements or get it from the attestation
	if *downloadLaunchEndoresements {
		bucketName := "gce_tcb_integrity"
		objectName := fmt.Sprintf("ovmf_x64_csm/sevsnp/%s.binarypb", hex.EncodeToString(measurement))

		fmt.Printf("- downloading launch endorsments from GCS: gs://%s/%s\n", bucketName, objectName)
		// download storage binary from gcp
		ctx := context.Background()

		sclient, err := storage.NewClient(ctx, option.WithoutAuthentication())
		if err != nil {
			fmt.Fprintf(os.Stderr, "storage.NewClient: %v", err)
			os.Exit(1)
		}
		defer sclient.Close()

		rc, err := sclient.Bucket(bucketName).Object(objectName).NewReader(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Object(%q).NewReader: %v", objectName, err)
			os.Exit(1)
		}
		defer rc.Close()
		launchEndorsementBytes, err = io.ReadAll(rc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "io.ReadAll: %v", err)
			os.Exit(1)
		}
	} else {
		// extract it from the attestation directly
		fmt.Printf("- loading endorsements from attestation extras\n")
		if launchEndorsementBytes, ok = attestation.GetCertificateChain().GetExtras()[GCEFwCertGUID]; !ok {
			fmt.Fprintf(os.Stderr, "error reading launchendorsements from attestation")
			os.Exit(1)
		}
	}

	// 12. Parse the launch endorsment binary proto and extract
	launchEndoresement := &tcbpb.VMLaunchEndorsement{}
	err = proto.Unmarshal(launchEndorsementBytes, launchEndoresement)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to parse protobuf bytes: %v", err)
		os.Exit(1)
	}

	// write the launch endorsments to a file if we're doing attestation (not during verify)
	if *launchEndorsementFile != "" && *attest {
		lejsonBytes, err := protojson.Marshal(launchEndoresement)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to marshal proto to JSON: %v", err)
			os.Exit(1)
		}
		err = os.WriteFile(*launchEndorsementFile, lejsonBytes, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write JSON to file: %v", err)
			os.Exit(1)
		}
	}

	uefiGolden := &tcbpb.VMGoldenMeasurement{}
	err = proto.Unmarshal(launchEndoresement.SerializedUefiGolden, uefiGolden)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to parse protobuf bytes: %v", err)
		os.Exit(1)
	}

	sevsnp := uefiGolden.GetSevSnp()
	measurementLaunchPolicy := sevsnp.GetPolicy()

	if *debug {
		fmt.Printf("- launch Policy %d (%b)\n", measurementLaunchPolicy, measurementLaunchPolicy)

		u, err := uuid.FromBytes(sevsnp.GetFamilyId())
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to convert familiy ID bytes to UUID: %v", err)
			os.Exit(1)
		}

		fmt.Printf("- launch FamilyID %s\n", u.String())

		l, err := uuid.FromBytes(sevsnp.GetImageId())
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to convert familiy ID bytes to UUID: %v", err)
			os.Exit(1)
		}

		fmt.Printf("- launch ImageID %s\n", l.String())
	}

	// 13 comapre the guest poilicy is what is expected
	if uint64(*guestPolicyValue) != attestation.GetReport().GetPolicy() {
		fmt.Fprintf(os.Stderr, "guest policy mismatch: expected %d, got %d", uint64(*guestPolicyValue), attestation.GetReport().GetPolicy())
		os.Exit(1)
	}
	fmt.Printf("- guest policy matched: expected %d, got %d\n", uint64(*guestPolicyValue), attestation.GetReport().GetPolicy())

	fmt.Println("- guest policies from attestation")
	gp := parseGuestPolicy(attestation.GetReport().GetPolicy())
	fmt.Printf("    ABIMajor: %d\n", gp.ABIMajor)
	fmt.Printf("    ABIMinor: %d\n", gp.ABIMinor)
	fmt.Printf("    CXLAllow: %t\n", gp.CXLAllow)
	fmt.Printf("    CiphertextHiding: %t\n", gp.CiphertextHiding)
	fmt.Printf("    Debug: %t\n", gp.Debug)
	fmt.Printf("    MemAES256XTS: %t\n", gp.MemAES256XTS)
	fmt.Printf("    PageSwapDisable: %t\n", gp.PageSwapDisable)
	fmt.Printf("    RAPLDis: %t\n", gp.RAPLDis)
	fmt.Printf("    SMT: %t\n", gp.SMT)
	fmt.Printf("    SingleSocket: %t\n", gp.SingleSocket)

	fmt.Println("- crosschecking uefi golden image measurments")
	// 14. Compare all the endorsement measurements against any values the user supplied
	expectedLaunchEndorsemnts := make(map[uint32]string)
	if *endorsmentMeasurments != "" {
		for _, i := range strings.Split(*endorsmentMeasurments, ",") {
			c := strings.Split(i, ":")
			jc, err := strconv.Atoi(c[0])
			if err != nil {
				fmt.Fprintf(os.Stderr, "error converting index %v\n", err)
				os.Exit(1)
			}
			expectedLaunchEndorsemnts[uint32(jc)] = c[1]
		}
	}

	// print the measurmeents
	for i, m := range uefiGolden.GetSevSnp().GetMeasurements() {
		if *debug {
			fmt.Printf("- launch Measurement %d: %s\n", i, hex.EncodeToString(m))
		}

		// index 2 is the root measurement
		if i == 2 {
			if !bytes.Equal(m, measurement) {
				fmt.Fprintf(os.Stderr, "Measurment failure, expected [%s], got [%s]", hex.EncodeToString(measurement), hex.EncodeToString(m))
				os.Exit(1)
			}
		}
		if endorsmentValue, ok := expectedLaunchEndorsemnts[i]; ok {
			if endorsmentValue != hex.EncodeToString(m) {
				fmt.Fprintf(os.Stderr, "endorsment values mismatch:  expected [%s], got [%s]", endorsmentValue, hex.EncodeToString(m))
				os.Exit(1)
			}
		}
	}

	// verify the  UEFI  binary
	// https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware
	if *debug {
		fmt.Printf("- UEFI from launch Endorsement %s\n", hex.EncodeToString(uefiGolden.GetDigest()))
	}

	fmt.Println("- verifying uefi binary")

	// 15. Acqure the GCP UEFI binary
	var uefiBytes []byte
	if *downloadUEFI {
		fmt.Printf("- downloading UEFI from gs://gce_tcb_integrity/ovmf_x64_csm/%s.fd\n", hex.EncodeToString(uefiGolden.GetDigest()))

		ctx := context.Background()
		sclient, err := storage.NewClient(ctx, option.WithoutAuthentication())
		if err != nil {
			fmt.Fprintf(os.Stderr, "storage.NewClient: %v", err)
			os.Exit(1)
		}
		defer sclient.Close()

		rcg, err := sclient.Bucket("gce_tcb_integrity").Object(fmt.Sprintf("ovmf_x64_csm/%s.fd", hex.EncodeToString(uefiGolden.GetDigest()))).NewReader(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Object(%q).NewReader: %v", hex.EncodeToString(uefiGolden.GetDigest()), err)
			os.Exit(1)
		}
		defer rcg.Close()
		uefiBytes, err = io.ReadAll(rcg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "io.ReadAll: %v", err)
			os.Exit(1)
		}
	} else {
		fmt.Printf("- reading local uefi binary %s\n", *uefiFile)
		uefiBytes, err = os.ReadFile(*uefiFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading uefi: %v", err)
			os.Exit(1)
		}
	}

	// 16. Verify UEFI binary matches what we expected from the verified golend image proto
	dataghashed := sha512.Sum384(uefiBytes)

	if *debug {
		fmt.Printf("- UEFI hash %s\n", hex.EncodeToString(dataghashed[:]))
	}

	// 16. Verify UEFI binary sha384 digest matches what we see in the golend image proto `uefiGolden.GetDigest()`

	// compare the digest for the UEFI in the struct with the UEFI we got online or from file
	if !bytes.Equal(uefiGolden.GetDigest(), dataghashed[:]) {
		fmt.Fprintf(os.Stderr, "UEFI Hash values do not match.  expected %s,  got %s", hex.EncodeToString(uefiGolden.GetDigest()), hex.EncodeToString(dataghashed[:]))
		os.Exit(1)
	}

	fmt.Printf("- UEFI hash matches expected value from golden image expected %s,  got %s\n", hex.EncodeToString(uefiGolden.GetDigest()), hex.EncodeToString(dataghashed[:]))
	// 17. Download or locally read the GCP TCB Root CA

	var tcbCertBytes []byte
	if *downloadTCBCerts {
		fmt.Printf("- download gcp tcb certs %s\n", *gcpTCBCertURL)
		resp, err := http.Get(*gcpTCBCertURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Request failed: %v", err)
			os.Exit(1)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "Unexpected status code: %d", resp.StatusCode)
			os.Exit(1)
		}

		tcbCertBytes, err = io.ReadAll(resp.Body)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to read body: %v", err)
			os.Exit(1)
		}
	} else {
		fmt.Printf("- reading local  gcp tcb certs %s\n", *gcpTCBCertFIle)

		tcbCertBytes, err = os.ReadFile(*gcpTCBCertFIle)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to tcb file: %v", err)
			os.Exit(1)
		}
	}

	cert, err := x509.ParseCertificate(tcbCertBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to parse certificate: %v", err)
		os.Exit(1)
	}

	if *debug {
		// Access certificate fields
		fmt.Printf("  GCE-cc-tcb-root_1 Subject:    %s\n", cert.Subject.CommonName)
		fmt.Printf("  GCE-cc-tcb-root_1 Issuer:     %s\n", cert.Issuer.CommonName)
		fmt.Printf("  GCE-cc-tcb-root_1 Serial:     %s\n", cert.SerialNumber)
	}

	// verify the leaf cert to the roots
	rootBlock := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}
	rootCert := pem.EncodeToMemory(rootBlock)

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootCert) {
		fmt.Fprintf(os.Stderr, "failed to parse CA certificate")
		os.Exit(1)
	}

	// 18. Verify the cert from the golden image was issued by the GCE TCB Root
	launchCertDER := uefiGolden.GetCert()
	leafCert, err := x509.ParseCertificate(launchCertDER)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to parse certificate: %v", err)
		os.Exit(1)
	}

	opts := x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if _, err := leafCert.Verify(opts); err != nil {
		fmt.Fprintf(os.Stderr, "certificate verification failed: %v", err)
		os.Exit(1)
	}

	fmt.Printf("- verified cert from the golden image was issued by the GCE TCB Root\n")

	//19. Verify the signature of the golden uefi
	signature := launchEndoresement.GetSignature()
	lebytes := launchEndoresement.GetSerializedUefiGolden()

	// hash the image
	hashed := sha256.Sum256([]byte(lebytes))

	// verify with the leaf cert
	err = rsa.VerifyPSS(
		leafCert.PublicKey.(*rsa.PublicKey),
		crypto.SHA256,
		hashed[:],
		signature,
		nil,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Verification failed: %v", err)
		os.Exit(1)
	}

	fmt.Printf("- verified golden image UEFI signature is valid\n")

}

type guestPolicy struct {
	ABIMinor         uint8
	ABIMajor         uint8
	SMT              bool
	MigrateMA        bool
	Debug            bool
	SingleSocket     bool
	CXLAllow         bool
	MemAES256XTS     bool
	RAPLDis          bool
	CiphertextHiding bool
	PageSwapDisable  bool
}

func parseGuestPolicy(raw uint64) guestPolicy {
	return guestPolicy{
		ABIMinor:         uint8(raw & 0xFF),        // Bits 7:0
		ABIMajor:         uint8((raw >> 8) & 0xFF), // Bits 15:8
		SMT:              (raw & (1 << 16)) != 0,   // Bit 16
		MigrateMA:        (raw & (1 << 18)) != 0,   // Bit 18
		Debug:            (raw & (1 << 19)) != 0,   // Bit 19
		SingleSocket:     (raw & (1 << 20)) != 0,   // Bit 20
		CXLAllow:         (raw & (1 << 21)) != 0,   // Bit 21
		MemAES256XTS:     (raw & (1 << 22)) != 0,   // Bit 22
		RAPLDis:          (raw & (1 << 23)) != 0,   // Bit 23
		CiphertextHiding: (raw & (1 << 24)) != 0,   // Bit 24
		PageSwapDisable:  (raw & (1 << 25)) != 0,   // Bit 25
	}
}
