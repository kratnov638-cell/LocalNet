//go:build windows

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/device"
)

const (
	identityRecordVersion = 1
	identityEnvelopeSize  = 10
	identityRecordSize    = 62
	maxIdentityFileSize   = 16 * 1024
	identityDirectoryDACL = "D:P(A;OICI;FA;;;SY)"
	identityFileDACL      = "D:P(A;;FA;;;SY)"
	identityDPAPIEntropy  = "LocalNet.Identity.v1"
	identitySystemSID     = "S-1-5-18"
)

type localIdentity struct {
	DeviceID   [16]byte
	PrivateKey device.NoisePrivateKey
	PublicKey  device.NoisePublicKey
	CreatedAt  uint64
}

func (identity localIdentity) controlView() controlIdentityData {
	fingerprint := sha256.Sum256(identity.PublicKey[:])
	return controlIdentityData{
		DeviceID:    hex.EncodeToString(identity.DeviceID[:]),
		PublicKey:   hex.EncodeToString(identity.PublicKey[:]),
		Fingerprint: hex.EncodeToString(fingerprint[:16]),
	}
}

func (identity *localIdentity) zeroPrivateKey() {
	clear(identity.PrivateKey[:])
}

func loadOrCreateIdentity() (localIdentity, error) {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return localIdentity{}, errors.New("ProgramData environment variable is unavailable")
	}
	directory := filepath.Join(programData, "LocalNet")
	if err := ensureIdentityDirectory(directory); err != nil {
		return localIdentity{}, err
	}
	return loadOrCreateIdentityIn(directory, readIdentityFile, writeNewIdentityFile)
}

func loadOrCreateIdentityIn(
	directory string,
	readFile func(string) ([]byte, error),
	writeFile func(string, []byte) error,
) (localIdentity, error) {
	path := filepath.Join(directory, "identity.dpapi")
	protected, err := readFile(path)
	if err == nil {
		return decodeProtectedIdentity(protected)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return localIdentity{}, err
	}

	identity, err := generateLocalIdentity()
	if err != nil {
		return localIdentity{}, err
	}
	plaintext := encodeIdentityRecord(identity)
	defer clear(plaintext)
	protected, err = protectIdentityRecord(plaintext)
	if err != nil {
		identity.zeroPrivateKey()
		return localIdentity{}, err
	}
	if err := writeFile(path, protected); err != nil {
		identity.zeroPrivateKey()
		if errors.Is(err, os.ErrExist) {
			existing, readErr := readFile(path)
			if readErr == nil {
				return decodeProtectedIdentity(existing)
			}
			return localIdentity{}, fmt.Errorf("identity was created concurrently but could not be reloaded: %w", readErr)
		}
		return localIdentity{}, err
	}
	return identity, nil
}

func generateLocalIdentity() (localIdentity, error) {
	var identity localIdentity
	if _, err := rand.Read(identity.DeviceID[:]); err != nil {
		return localIdentity{}, fmt.Errorf("generate LocalNet device ID: %w", err)
	}
	var rawPrivateKey [32]byte
	if _, err := rand.Read(rawPrivateKey[:]); err != nil {
		return localIdentity{}, fmt.Errorf("generate WireGuard private key: %w", err)
	}
	copy(identity.PrivateKey[:], rawPrivateKey[:])
	clear(rawPrivateKey[:])
	if identity.PrivateKey.IsZero() {
		return localIdentity{}, errors.New("cryptographic random source returned a zero private key")
	}
	publicKey, err := deriveWireGuardPublicKey(identity.PrivateKey)
	if err != nil {
		identity.zeroPrivateKey()
		return localIdentity{}, err
	}
	identity.PublicKey = publicKey
	if allZero(identity.DeviceID[:]) || allZero(identity.PublicKey[:]) {
		identity.zeroPrivateKey()
		return localIdentity{}, errors.New("generated LocalNet identity contains a zero value")
	}
	identity.CreatedAt = uint64(time.Now().Unix())
	return identity, nil
}

func encodeIdentityRecord(identity localIdentity) []byte {
	record := make([]byte, identityRecordSize)
	copy(record[:4], "LNIR")
	binary.BigEndian.PutUint16(record[4:6], identityRecordVersion)
	copy(record[6:22], identity.DeviceID[:])
	copy(record[22:54], identity.PrivateKey[:])
	binary.BigEndian.PutUint64(record[54:62], identity.CreatedAt)
	return record
}

func decodeIdentityRecord(record []byte) (localIdentity, error) {
	if len(record) != identityRecordSize || string(record[:4]) != "LNIR" || binary.BigEndian.Uint16(record[4:6]) != identityRecordVersion {
		return localIdentity{}, errors.New("LocalNet identity record has an invalid format or version")
	}
	var identity localIdentity
	copy(identity.DeviceID[:], record[6:22])
	if allZero(identity.DeviceID[:]) || allZero(record[22:54]) {
		return localIdentity{}, errors.New("LocalNet identity record contains a zero identifier or key")
	}
	copy(identity.PrivateKey[:], record[22:54])
	if identity.PrivateKey.IsZero() {
		return localIdentity{}, errors.New("LocalNet identity private key is invalid")
	}
	publicKey, err := deriveWireGuardPublicKey(identity.PrivateKey)
	if err != nil {
		identity.zeroPrivateKey()
		return localIdentity{}, err
	}
	identity.PublicKey = publicKey
	if allZero(identity.PublicKey[:]) {
		identity.zeroPrivateKey()
		return localIdentity{}, errors.New("LocalNet identity public key is invalid")
	}
	identity.CreatedAt = binary.BigEndian.Uint64(record[54:62])
	if identity.CreatedAt == 0 {
		identity.zeroPrivateKey()
		return localIdentity{}, errors.New("LocalNet identity creation time is invalid")
	}
	return identity, nil
}

func deriveWireGuardPublicKey(privateKey device.NoisePrivateKey) (device.NoisePublicKey, error) {
	publicBytes, err := curve25519.X25519(privateKey[:], curve25519.Basepoint)
	if err != nil {
		return device.NoisePublicKey{}, fmt.Errorf("derive WireGuard public key: %w", err)
	}
	var publicKey device.NoisePublicKey
	copy(publicKey[:], publicBytes)
	return publicKey, nil
}

func protectIdentityRecord(plaintext []byte) ([]byte, error) {
	protected, err := dpapiProtect(plaintext)
	if err != nil {
		return nil, err
	}
	if len(protected) == 0 || len(protected) > maxIdentityFileSize-identityEnvelopeSize {
		return nil, errors.New("DPAPI returned an invalid protected identity size")
	}
	envelope := make([]byte, identityEnvelopeSize+len(protected))
	copy(envelope[:4], "LNDP")
	binary.BigEndian.PutUint16(envelope[4:6], identityRecordVersion)
	binary.BigEndian.PutUint32(envelope[6:10], uint32(len(protected)))
	copy(envelope[10:], protected)
	clear(protected)
	return envelope, nil
}

func decodeProtectedIdentity(envelope []byte) (localIdentity, error) {
	if len(envelope) < identityEnvelopeSize || len(envelope) > maxIdentityFileSize ||
		string(envelope[:4]) != "LNDP" || binary.BigEndian.Uint16(envelope[4:6]) != identityRecordVersion {
		return localIdentity{}, errors.New("LocalNet protected identity envelope is invalid")
	}
	protectedLength := int(binary.BigEndian.Uint32(envelope[6:10]))
	if protectedLength == 0 || protectedLength != len(envelope)-identityEnvelopeSize {
		return localIdentity{}, errors.New("LocalNet protected identity length is invalid")
	}
	plaintext, err := dpapiUnprotect(envelope[identityEnvelopeSize:])
	if err != nil {
		return localIdentity{}, fmt.Errorf("unprotect LocalNet identity with LocalSystem DPAPI scope: %w", err)
	}
	defer clear(plaintext)
	return decodeIdentityRecord(plaintext)
}

func dpapiProtect(plaintext []byte) ([]byte, error) {
	return dpapiProtectWithEntropy(plaintext, identityDPAPIEntropy)
}

func dpapiProtectWithEntropy(plaintext []byte, entropyValue string) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("cannot protect an empty LocalNet state record")
	}
	entropy := []byte(entropyValue)
	input := windows.DataBlob{Size: uint32(len(plaintext)), Data: &plaintext[0]}
	optionalEntropy := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	var output windows.DataBlob
	if err := windows.CryptProtectData(&input, nil, &optionalEntropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		return nil, fmt.Errorf("CryptProtectData: %w", err)
	}
	if output.Data == nil || output.Size == 0 {
		return nil, errors.New("CryptProtectData returned an empty result")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}

func dpapiUnprotect(protected []byte) ([]byte, error) {
	return dpapiUnprotectWithEntropy(protected, identityDPAPIEntropy)
}

func dpapiUnprotectWithEntropy(protected []byte, entropyValue string) ([]byte, error) {
	if len(protected) == 0 {
		return nil, errors.New("cannot unprotect an empty LocalNet state record")
	}
	entropy := []byte(entropyValue)
	input := windows.DataBlob{Size: uint32(len(protected)), Data: &protected[0]}
	optionalEntropy := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	var output windows.DataBlob
	if err := windows.CryptUnprotectData(&input, nil, &optionalEntropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		return nil, fmt.Errorf("CryptUnprotectData: %w", err)
	}
	if output.Data == nil || output.Size == 0 {
		return nil, errors.New("CryptUnprotectData returned an empty result")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}

func ensureIdentityDirectory(path string) error {
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err == nil {
		if attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("LocalNet identity directory is not a regular directory")
		}
		return verifySystemOnlyPath(path, identityDirectoryDACL)
	}
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("inspect LocalNet identity directory: %w", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create LocalNet identity directory: %w", err)
		}
		return verifySystemOnlyPath(path, identityDirectoryDACL)
	}
	if err := setSystemOnlyDACL(path, identityDirectoryDACL); err != nil {
		return fmt.Errorf("secure LocalNet identity directory: %w", err)
	}
	return verifySystemOnlyPath(path, identityDirectoryDACL)
}

func inspectIdentityDirectory(path string) error {
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return os.ErrNotExist
		}
		return fmt.Errorf("inspect LocalNet identity directory: %w", err)
	}
	if attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("LocalNet identity directory is not a regular directory")
	}
	return verifySystemOnlyPath(path, identityDirectoryDACL)
}

func readIdentityFile(path string) ([]byte, error) {
	return readIdentityFileLimit(path, maxIdentityFileSize)
}

func readIdentityFileLimit(path string, maximumSize int64) ([]byte, error) {
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("inspect LocalNet identity file: %w", err)
	}
	if attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, errors.New("LocalNet identity path is not a regular file")
	}
	if err := verifySystemOnlyPath(path, identityFileDACL); err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat LocalNet identity file: %w", err)
	}
	if info.Size() < identityEnvelopeSize || info.Size() > maximumSize {
		return nil, errors.New("LocalNet identity file size is outside the accepted bounds")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read LocalNet identity file: %w", err)
	}
	return data, nil
}

func writeNewIdentityFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create LocalNet identity file: %w", err)
	}
	defer file.Close()
	if err := setSystemOnlyDACL(path, identityFileDACL); err != nil {
		return fmt.Errorf("secure LocalNet identity file: %w", err)
	}
	if err := verifySystemOnlyPath(path, identityFileDACL); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write LocalNet identity file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("flush LocalNet identity file: %w", err)
	}
	return verifySystemOnlyPath(path, identityFileDACL)
}

func setSystemOnlyDACL(path, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("could not construct SYSTEM-only DACL")
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

func verifySystemOnlyPath(path, expectedDACL string) error {
	descriptor, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("read LocalNet identity path security: %w", err)
	}
	owner, ownerDefaulted, err := descriptor.Owner()
	if err != nil || ownerDefaulted || owner == nil || owner.String() != identitySystemSID {
		return errors.New("LocalNet identity path is not owned by LocalSystem")
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("LocalNet identity path DACL is not protected")
	}
	if _, defaulted, err := descriptor.DACL(); err != nil || defaulted {
		return errors.New("LocalNet identity path DACL is missing or defaulted")
	}
	sddl := descriptor.String()
	index := strings.Index(sddl, "D:")
	if index < 0 || !matchesSystemOnlyDACL(sddl[index:], expectedDACL) {
		return fmt.Errorf("LocalNet identity path DACL does not match the SYSTEM-only policy: %s", sddl)
	}
	return nil
}

// Windows may report SE_DACL_AUTO_INHERITED in the descriptor returned for a
// protected DACL. That control bit does not add or change an ACE. Keep the
// protected-DACL check above, require every other DACL control flag and ACE to
// match exactly, and ignore only the informational AUTO_INHERITED flag.
func matchesSystemOnlyDACL(actual, expected string) bool {
	actualControl, actualACEs, actualOK := splitDACL(actual)
	expectedControl, expectedACEs, expectedOK := splitDACL(expected)
	if !actualOK || !expectedOK {
		return false
	}
	actualControl = strings.ReplaceAll(actualControl, "AI", "")
	return actualControl == expectedControl && actualACEs == expectedACEs
}

func splitDACL(sddl string) (controlFlags, aces string, ok bool) {
	if !strings.HasPrefix(sddl, "D:") {
		return "", "", false
	}
	aceStart := strings.IndexByte(sddl, '(')
	if aceStart < 2 {
		return "", "", false
	}
	return sddl[2:aceStart], sddl[aceStart:], true
}
