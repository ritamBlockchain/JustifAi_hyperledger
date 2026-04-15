// MIT License
//
// Copyright (c) 2026 Jadequest Consulting
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

// Roles
const (
	ROLE_PRINCIPAL  = "PRINCIPAL"  // The University Uploader or the uploader but there are 2 principles 1 for the upload and another one is for the approval of the uploasded document by signing the message by the private key present in the HSM if it is disputed the HSM then signatures are done by the cloud certificate signing management by kms
	ROLE_TEACHER    = "TEACHER"    // The Public Verifier
	ROLE_STUDENT    = "STUDENT"    // The Recipient or the reciever
	ROLE_SUPERADMIN = "SUPERADMIN" // Developer maintainer
)

// writeAuditLog persists an immutable audit entry to CouchDB
func (c *AcademicCertContract) writeAuditLog(ctx contractapi.TransactionContextInterface, credentialId, action, details string) {
	txTimestamp, _ := ctx.GetStub().GetTxTimestamp()
	timestamp := time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339)
	actor, _ := ctx.GetClientIdentity().GetID()
	txId := ctx.GetStub().GetTxID()

	log := AuditLog{
		DocType:      "AUDIT",
		CredentialId: credentialId,
		Action:       action,
		Actor:        actor,
		Timestamp:    timestamp,
		TxId:         txId,
		Details:      details,
	}

	logEntryKey := fmt.Sprintf("AUDIT_%s_%s", credentialId, txId)
	logBytes, _ := json.Marshal(log)
	ctx.GetStub().PutState(logEntryKey, logBytes)
}

// @title AcademicCertContract
// @notice This is the main smart contract for the JustifAi Academic Credential management system on Hyperledger Fabric.
// @dev Inherits from contractapi.Contract to serve as a Fabric chaincode.
type AcademicCertContract struct {
	contractapi.Contract
}

// W3C Verifiable Credential Structure
type VerifiableCredential struct {
	DocType           string                 `json:"docType"` // For CouchDB indexing for  what type of operation we are implememting
	Context           []string               `json:"@context"`
	Id                string                 `json:"id"`
	Type              []string               `json:"type"`
	Issuer            string                 `json:"issuer"` // W3C Decentralized identity  of University
	IssuanceDate      string                 `json:"issuanceDate"`
	CredentialSubject map[string]interface{} `json:"credentialSubject"` // Parsed Student Data
	RawJson           string                 `json:"rawJson"`           // Original JSON Content
	Proof             CredentialProof        `json:"proof"`
	IsPrincipalSigned bool                   `json:"isPrincipalSigned"`
	IsTeacherVerified bool                   `json:"isTeacherVerified"`
	UploadedBy        string                 `json:"uploadedBy"`
	SignedBy          string                 `json:"signedBy"`
	HSMKeyId          string                 `json:"hsmKeyId"`
	KMSKeyId          string                 `json:"kmsKeyId"`
	IsAnchored        bool                   `json:"isAnchored"`
	PolygonTxId       string                 `json:"polygonTxId"` // Hash of the transaction on Polygon
}

type AuditLog struct {
	DocType      string `json:"docType"` // "AUDIT"
	CredentialId string `json:"credentialId"`
	Action       string `json:"action"`
	Actor        string `json:"actor"`
	Timestamp    string `json:"timestamp"`
	TxId         string `json:"txId"`
	Details      string `json:"details"`
}

type CredentialProof struct {
	Type        string `json:"type"` // e.g. "MerkleProof2026"
	Created     string `json:"created"`
	ContentHash string `json:"contentHash"` // The deterministic Merkle integrity hash over here we are using keccak256
	Signature   string `json:"signature"`   // The HSM/KMS cryptographic signature
	Purpose     string `json:"proofPurpose"`
}

// @notice uploadDocumenthashandjson allows a Principal to upload a new W3C-compliant student document.
// @dev This function ensures W3C Identity compliance by structuring the JSON as a Verifiable Credential and generates a content hash.
// @param ctx The transaction context interface.
// @param credentialId The unique identifier for the credential (e.g. DOC-123).
// @param issuerDid The decentralized identifier of the issuing university.
// @param jsonContent The raw JSON string of the document content to be anchored.
// @param hsmKeyId The reference ID to the Hardware Security Module key for later signing.
// @param kmsKeyId The reference ID to the Cloud Key Management Service key.
// @return string Returns the generated deterministic Merkle Hash of the credential subject.
// @return error Returns an error if the transaction fails due to validation or state put issues.
func (c *AcademicCertContract) UploadDocumentHashAndJson(ctx contractapi.TransactionContextInterface, credentialId string, issuerDid string, jsonContent string, hsmKeyId string, kmsKeyId string) (string, error) {
	// 1. Access Control: Only Principal can upload
	err := ctx.GetClientIdentity().AssertAttributeValue("role", ROLE_PRINCIPAL)
	if err != nil {
		return "", fmt.Errorf("access denied: only Principal can upload documents")
	}
	if issuerDid == " " {
		issuerDid = " "
	}

	// 2. Parse JSON Content (The Credential Subject)
	var subjectData map[string]interface{}
	if err := json.Unmarshal([]byte(jsonContent), &subjectData); err != nil {
		return "", fmt.Errorf("invalid Credential Subject JSON: %v", err)
	}

	// 3. Generate Deterministic Merkle/Content Hash
	keys := make([]string, 0, len(subjectData))
	for k := range subjectData {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buffer bytes.Buffer
	for _, k := range keys {
		buffer.WriteString(fmt.Sprintf("%v:%v|", k, subjectData[k]))
	}

	hash := sha256.Sum256(buffer.Bytes())
	merkleHash := hex.EncodeToString(hash[:])

	// 4. Build W3C Verifiable Credential
	txTimestamp, _ := ctx.GetStub().GetTxTimestamp()
	timestamp := time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339)

	clientId, _ := ctx.GetClientIdentity().GetID()
	vc := VerifiableCredential{
		DocType:           "VC",
		Context:           []string{"https://www.w3.org/2018/credentials/v1", "https://purl.imsglobal.org/spec/ob/v3p0/context.json"},
		Id:                "urn:did:kbc:" + credentialId,
		Type:              []string{"VerifiableCredential", "AcademicDegreeCredential"},
		Issuer:            issuerDid,
		IssuanceDate:      timestamp,
		CredentialSubject: subjectData,
		RawJson:           jsonContent, // Explicitly storing the raw JSON into CouchDB
		Proof: CredentialProof{
			Type:        "MerkleProof2026", // over here we are mentioning the type
			Created:     timestamp,
			ContentHash: merkleHash,
			Purpose:     "assertionMethod",
		},
		IsPrincipalSigned: false,
		IsTeacherVerified: false,
		UploadedBy:        clientId,
		HSMKeyId:          hsmKeyId, // over here this is the access token
		KMSKeyId:          kmsKeyId,
	}

	recordBytes, _ := json.Marshal(vc)

	// Storing using the Credential ID as key
	err = ctx.GetStub().PutState(vc.Id, recordBytes)
	if err != nil {
		return "", err
	}

	// 6. Audit & Event
	c.writeAuditLog(ctx, vc.Id, "UPLOAD", "W3C Credential initial upload by Principal")
	ctx.GetStub().SetEvent("CredentialUploaded", []byte(vc.Id))

	return merkleHash, nil
}

type BulkItem struct {
	CredentialId string `json:"credentialId"`
	IssuerDid    string `json:"issuerDid"`
	JsonContent  string `json:"jsonContent"`
}

// @notice Retrieves all W3C Verifiable Credentials stored on the complete ledger.
// @dev Restricted to the SUPERADMIN role using CouchDB rich queries (selector).
// @param ctx The transaction context interface.
// @return []VerifiableCredential Returns a list of all verifiable credentials available.
// @return error Returns an error if the query fails or authorization is denied.
func (c *AcademicCertContract) GetAllDocumentDetails(ctx contractapi.TransactionContextInterface) ([]VerifiableCredential, error) {
	err := ctx.GetClientIdentity().AssertAttributeValue("role", ROLE_SUPERADMIN)
	if err != nil {
		return nil, fmt.Errorf("access denied: only Super Admin can perform get all Documents operation")
	}

	queryString := `{"selector":{"docType":"VC"}}`
	resultsIterator, err := ctx.GetStub().GetQueryResult(queryString)
	if err != nil {
		return nil, fmt.Errorf("failed to get query result: %v", err)
	}
	defer resultsIterator.Close()

	var credentials []VerifiableCredential
	for resultsIterator.HasNext() {
		queryResponse, err := resultsIterator.Next()
		if err != nil {
			return nil, err
		}

		var vc VerifiableCredential
		err = json.Unmarshal(queryResponse.Value, &vc)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal credential: %v", err)
		}
		credentials = append(credentials, vc)
	}

	return credentials, nil
}

// @notice BulkDocumentHashAndJson allows the Principal to upload multiple raw documents in a single batch transaction.
// @dev Each document is mapped, hashed deterministically, transformed into a W3C Verifiable Credential and stored in CouchDB.
// @param ctx The transaction context interface.
// @param bulkDataJson An array of BulkItem structures represented as a JSON string payload.
// @param hsmKeyId The reference ID to the Hardware Security Module key for signing validation.
// @param kmsKeyId The reference to the Cloud Key Management Service key.
// @return string A summary metric of the batch processing result.
// @return error Returns an error if the bulk upload transaction encounters parsing or permission issues.
func (c *AcademicCertContract) BulkDocumentHashAndJson(ctx contractapi.TransactionContextInterface, bulkDataJson string, hsmKeyId string, kmsKeyId string) (string, error) {
	// 1. Access Control
	err := ctx.GetClientIdentity().AssertAttributeValue("role", ROLE_PRINCIPAL)
	if err != nil {
		return "", fmt.Errorf("access denied: only Principal can perform bulk uploads")
	}

	clientId, _ := ctx.GetClientIdentity().GetID()

	var items []BulkItem
	if err := json.Unmarshal([]byte(bulkDataJson), &items); err != nil {
		return "", fmt.Errorf("invalid bulk JSON format (expected array of BulkItem): %v", err)
	}

	if len(items) == 0 {
		return "", fmt.Errorf("no documents provided in batch")
	}

	var processedHashes []string

	// 2. Process each item in the batch
	for _, item := range items {
		// Call our standard W3C processing logic for each item
		// (We inline a simplified version to handle the specific bulk return requirement)

		var subjectData map[string]interface{}
		json.Unmarshal([]byte(item.JsonContent), &subjectData)

		// Deterministic hashing
		keys := make([]string, 0, len(subjectData))
		for k := range subjectData {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var buffer bytes.Buffer
		for _, k := range keys {
			buffer.WriteString(fmt.Sprintf("%v:%v|", k, subjectData[k]))
		}
		hash := sha256.Sum256(buffer.Bytes())
		merkleHash := hex.EncodeToString(hash[:])

		txTimestamp, _ := ctx.GetStub().GetTxTimestamp()
		timestamp := time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339)

		vc := VerifiableCredential{
			DocType:           "VC",
			Context:           []string{"https://www.w3.org/2018/credentials/v1"},
			Id:                "urn:did:kbc:" + item.CredentialId,
			Type:              []string{"VerifiableCredential", "AcademicDegreeCredential"},
			Issuer:            item.IssuerDid,
			IssuanceDate:      timestamp,
			CredentialSubject: subjectData,
			RawJson:           item.JsonContent,
			Proof: CredentialProof{
				Type:        "MerkleProof2026",
				Created:     timestamp,
				ContentHash: merkleHash,
				Purpose:     "assertionMethod",
			},
			IsPrincipalSigned: false,
			IsTeacherVerified: false,
			UploadedBy:        clientId,
			HSMKeyId:          hsmKeyId,
			KMSKeyId:          kmsKeyId,
		}

		recordBytes, _ := json.Marshal(vc)
		ctx.GetStub().PutState(vc.Id, recordBytes)
		processedHashes = append(processedHashes, merkleHash)

		// Audit per item
		c.writeAuditLog(ctx, vc.Id, "BULK_UPLOAD", "Part of batch bulk upload")
	}

	// 3. Trigger Batch Event
	summary := fmt.Sprintf("BatchProcessed: %d documents", len(items))
	ctx.GetStub().SetEvent("BulkDocumentsUploaded", []byte(summary))

	return summary, nil
}

// @notice PrincipalApprove allows a SECOND Principal to approve and sign the underlying document using HSM/KMS validation.
// @dev Resolves a Maker-Checker workflow. Uploader cannot approve. Receives off-chain signature and finalizes document.
// @param ctx The transaction context interface.
// @param credentialId The unique ID of the specific credential to approve.
// @param signature The cryptographic signature string returned by the external HSM/KMS.
// @return error Returns an error if role constraints, checks, or ledger updates fail.
func (c *AcademicCertContract) PrincipalApprove(ctx contractapi.TransactionContextInterface, credentialId string, signature string) error {
	err := ctx.GetClientIdentity().AssertAttributeValue("role", ROLE_PRINCIPAL)
	if err != nil {
		return fmt.Errorf("access denied: only another Principal can approve")
	}

	clientId, _ := ctx.GetClientIdentity().GetID()
	ledgerKey := "urn:did:kbc:" + credentialId            // this will be fetched from couchdb
	recordBytes, err := ctx.GetStub().GetState(ledgerKey) // this is the process we are fetching it from the couchDb
	if err != nil || recordBytes == nil {
		return fmt.Errorf("credential not found")
	}

	var vc VerifiableCredential
	if err := json.Unmarshal(recordBytes, &vc); err != nil {
		return fmt.Errorf("failed to unmarshal credential: %v", err)
	}

	// Ensure the same principal doesn't approve their own upload (Maker-Checker security)
	if vc.UploadedBy == clientId {
		return fmt.Errorf("security violation: the uploader cannot be the approver")
	}

	if vc.IsPrincipalSigned {
		return fmt.Errorf("document is already signed by a principal")
	}

	// Update the W3C Proof with the HSM/KMS signature
	vc.IsPrincipalSigned = true
	vc.SignedBy = clientId
	vc.Proof.Signature = signature        // This is the signature from HSM/KMS
	vc.Proof.Type = "HSM-KMS-Signed-2026" // over here this is where the status of the signing we are setting in the ledger state( world state)

	// Automate the anchoring process immediately after signing
	// We pass the struct pointer so it can be mutated before we perform PutState
	_, err = c.anchorMerkleHashForDocument(ctx, &vc, signature)
	if err != nil {
		return fmt.Errorf("document signed but anchoring failed: %v", err)
	}

	newBytes, _ := json.Marshal(vc)
	err = ctx.GetStub().PutState(ledgerKey, newBytes)
	if err != nil {
		return err
	}

	// 5. Audit & Event
	c.writeAuditLog(ctx, vc.Id, "PRINCIPAL_SIGN", "Cryptographic signature applied via HSM/KMS")
	ctx.GetStub().SetEvent("CredentialSignedByPrincipal", []byte(vc.Id))

	return nil
}

// @notice VerifyByTeacher allows Teachers to finalize document verification logic AFTER Principal Approval.
// @dev Validates the role of the Teacher and confirms if the Principal Maker-Checker phase is completed before marking verified.
// @param ctx The transaction context interface.
// @param credentialId The unique ID of the document to be verified.
// @return error Returns an error if verification fails, such as pending signatures.
func (c *AcademicCertContract) VerifyByTeacher(ctx contractapi.TransactionContextInterface, credentialId string) error {
	err := ctx.GetClientIdentity().AssertAttributeValue("role", ROLE_TEACHER)
	if err != nil {
		return fmt.Errorf("access denied: only Teachers can verify documents")
	}

	ledgerKey := "urn:did:kbc:" + credentialId
	recordBytes, err := ctx.GetStub().GetState(ledgerKey)
	if err != nil || recordBytes == nil {
		return fmt.Errorf("credential not found")
	}

	var vc VerifiableCredential
	if err := json.Unmarshal(recordBytes, &vc); err != nil {
		return fmt.Errorf("failed to unmarshal credential: %v", err)
	}

	if !vc.IsPrincipalSigned {
		return fmt.Errorf("cannot verify: document must be first signed by an Approving Principal")
	}

	vc.IsTeacherVerified = true
	newBytes, _ := json.Marshal(vc)

	err = ctx.GetStub().PutState(ledgerKey, newBytes)
	if err != nil {
		return err
	}

	ctx.GetStub().SetEvent("DocumentVerified", []byte(vc.Id))
	return nil
}

// @notice VerifyByTeacherWithJson allows Teachers to verify a document by explicitly submitted the raw JSON content.
// @dev The chaincode dynamically constructs the hash of the payload and asserts it against the CouchDB stored contentHash.
// @param ctx The transaction context interface.
// @param rawJson The raw, unmodified JSON string directly representing the student academic record.
// @return *VerifiableCredential Provides the fully verified and matched document state from ledger.
// @return error Returns an error if hash mismatch occurs or document cannot be evaluated yet.
func (c *AcademicCertContract) VerifyByTeacherWithJson(ctx contractapi.TransactionContextInterface, rawJson string) (*VerifiableCredential, error) {
	// 1. Access Control
	err := ctx.GetClientIdentity().AssertAttributeValue("role", ROLE_TEACHER)
	if err != nil {
		return nil, fmt.Errorf("access denied: only Teachers can verify documents via JSON")
	}

	// 2. Parse submitted JSON and calculate its deterministic Merkle Hash
	var subjectData map[string]interface{}
	if err := json.Unmarshal([]byte(rawJson), &subjectData); err != nil {
		return nil, fmt.Errorf("INVALID: submitted JSON is malformed: %v", err)
	}

	keys := make([]string, 0, len(subjectData))
	for k := range subjectData {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buffer bytes.Buffer
	for _, k := range keys {
		buffer.WriteString(fmt.Sprintf("%v:%v|", k, subjectData[k]))
	}
	hash := sha256.Sum256(buffer.Bytes())
	submittedHash := hex.EncodeToString(hash[:])

	// 3. Search CouchDB for a matching record by ContentHash
	// We use a CouchDB selector query to find a VC with this exact hash
	queryString := fmt.Sprintf(`{"selector":{"docType":"VC", "proof.contentHash":"%s"}}`, submittedHash)
	resultsIterator, err := ctx.GetStub().GetQueryResult(queryString)
	if err != nil {
		return nil, fmt.Errorf("CouchDB query failed: %v", err)
	}
	defer resultsIterator.Close()

	if !resultsIterator.HasNext() {
		return nil, fmt.Errorf("INVALID: No document found on blockchain matching this content")
	}

	queryResponse, _ := resultsIterator.Next()
	var vc VerifiableCredential
	if err := json.Unmarshal(queryResponse.Value, &vc); err != nil {
		return nil, fmt.Errorf("failed to unmarshal found credential: %v", err)
	}

	// 4. Verification Check and Update
	if !vc.IsPrincipalSigned {
		return nil, fmt.Errorf("INVALID: This document is on ledger but has not been signed by the Approving Principal yet")
	}

	// If already verified, just return it
	if vc.IsTeacherVerified {
		return &vc, nil
	}

	// Update record in CouchDB
	vc.IsTeacherVerified = true
	newBytes, _ := json.Marshal(vc)
	err = ctx.GetStub().PutState(vc.Id, newBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to update verification status in CouchDB: %v", err)
	}

	// 5. Trigger Event and Return Details
	c.writeAuditLog(ctx, vc.Id, "TEACHER_VERIFY", "Teacher matched raw JSON and verified authenticity")
	ctx.GetStub().SetEvent("CredentialVerifiedByTeacher", []byte(vc.Id))

	return &vc, nil
}

// @notice GetDocument sequentially retrieves a specific verified student credential via its known identifier.
// @dev Incorporates core security requirements checking for verified completion states by both roles.
// @param ctx The transaction context interface.
// @param credentialId Formatted URN identifying the target credential ID uniquely in the context.
// @return *VerifiableCredential Pointer returning the fetched complete W3C verification structured payload.
// @return error Returns an error if unable to locate or if state approvals are pending asynchronously.
func (c *AcademicCertContract) GetDocument(ctx contractapi.TransactionContextInterface, credentialId string) (*VerifiableCredential, error) {
	ledgerKey := "urn:did:kbc:" + credentialId
	recordBytes, err := ctx.GetStub().GetState(ledgerKey) // over here we are getting the key for the credential id
	if err != nil || recordBytes == nil {
		return nil, fmt.Errorf("credential not found")
	}

	var vc VerifiableCredential
	if err := json.Unmarshal(recordBytes, &vc); err != nil {
		return nil, fmt.Errorf("failed to unmarshal credential: %v", err)
	} // over here we are decentralizing the recordBytes into the vc variable of type VerifiableCredential

	// Security: Only return if both Principal and Teacher have verified
	if !vc.IsPrincipalSigned || !vc.IsTeacherVerified {
		return nil, fmt.Errorf("credential is still in the pending verification queue and yet not signed by the principal")
	}

	return &vc, nil
}

// @notice GetDocumentForQR generates the necessary extracted metadata structure used by UI interfaces to form authentic QR codes.
// @dev Asserts proper university roles (Principals/Teachers) and assures document execution stage validates QR representation.
// @param ctx The transaction context interface.
// @param credentialId Target credential string reference.
// @return *VerifiableCredential Read-only scope state variable reference for generating visuals locally.
// @return error Rejects with error on lack of prior prerequisite protocol steps.
func (c *AcademicCertContract) GetDocumentForQR(ctx contractapi.TransactionContextInterface, credentialId string) (*VerifiableCredential, error) {
	// 1. Access Control: Only Teachers and Principals
	role, _, _ := ctx.GetClientIdentity().GetAttributeValue("role")
	if role != ROLE_PRINCIPAL && role != ROLE_TEACHER {
		return nil, fmt.Errorf("access denied: only University Staff can generate verification QRs")
	}

	// 2. Fetch from CouchDB
	ledgerKey := "urn:did:kbc:" + credentialId
	recordBytes, err := ctx.GetStub().GetState(ledgerKey)
	if err != nil || recordBytes == nil {
		return nil, fmt.Errorf("credential not found")
	}

	var vc VerifiableCredential
	if err := json.Unmarshal(recordBytes, &vc); err != nil {
		return nil, fmt.Errorf("failed to unmarshal credential: %v", err)
	}

	// Only allow QR generation for documents that have passed the Principal Signing phase
	if !vc.IsPrincipalSigned {
		return nil, fmt.Errorf("credential is not yet ready for QR generation (needs Principal Approval)")
	}

	// The frontend will take this VC object and generate the QR code locally
	return &vc, nil
}

// @notice PublicVerifyWithJson grants unlimited permission access for anyone attempting to securely verify a locally held payload.
// @dev Anyone (Employer, Institution) submits JSON to verify authenticity via the hash. Contains NO role restrictions.
// @param ctx The transaction context interface.
// @param rawJson Externally submitted untrusted JSON data string payload to authenticate.
// @return *VerifiableCredential Safe state object resolving details on a successful exact cryptographic hash match.
// @return error Indicates rejection resulting in failure to confirm blockchain presence or completed signing procedures.
func (c *AcademicCertContract) PublicVerifyWithJson(ctx contractapi.TransactionContextInterface, rawJson string) (*VerifiableCredential, error) {
	// [NO ROLE CHECKS HERE] - This is a public endpoint

	// 1. Calculate deterministic Merkle Hash of the submitted JSON
	var subjectData map[string]interface{}
	if err := json.Unmarshal([]byte(rawJson), &subjectData); err != nil {
		return nil, fmt.Errorf("INVALID: payload is not a valid JSON object")
	}

	keys := make([]string, 0, len(subjectData))
	for k := range subjectData {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buffer bytes.Buffer
	for _, k := range keys {
		buffer.WriteString(fmt.Sprintf("%v:%v|", k, subjectData[k]))
	}
	hash := sha256.Sum256(buffer.Bytes())
	submittedHash := hex.EncodeToString(hash[:])

	// 2. Query CouchDB for a match
	queryString := fmt.Sprintf(`{"selector":{"docType":"VC", "proof.contentHash":"%s"}}`, submittedHash)
	resultsIterator, err := ctx.GetStub().GetQueryResult(queryString)
	if err != nil {
		return nil, fmt.Errorf("Verification service unavailable")
	}
	defer resultsIterator.Close()

	if !resultsIterator.HasNext() {
		return nil, fmt.Errorf("INVALID: This document does not exist on the KBCNMU blockchain")
	}

	queryResponse, _ := resultsIterator.Next()
	var vc VerifiableCredential
	json.Unmarshal(queryResponse.Value, &vc)

	// 3. Status Check
	// The document is only considered "Publicly Valid" if both Principals and Teachers have verified it.
	if !vc.IsPrincipalSigned || !vc.IsTeacherVerified {
		return nil, fmt.Errorf("INVALID: Document exists but has not completed the official university verification process")
	}

	return &vc, nil
}

// @notice Internal procedural utility directing Polygon Cross-Chain Merkle anchoring signals via Bridge Relayers.
// @dev Associates a transaction ref ID and invokes off-chain blockchain integration signals.
// @param ctx The standard context block interface reference.
// @param vc Mutable memory pointer to the currently modifying active Verifiable Credential.
// @param signature The reference transaction ID locally associated or passed by the Principal signer.
// @return string Transmits successful ledger ID correlation indicator.
// @return error Rejects when credentials exist without proper approvals or redundant anchoring is noticed.
func (c *AcademicCertContract) anchorMerkleHashForDocument(ctx contractapi.TransactionContextInterface, vc *VerifiableCredential, signature string) (string, error) {
	// 1. Access Control
	role, found, _ := ctx.GetClientIdentity().GetAttributeValue("role")
	if !found || (role != ROLE_PRINCIPAL && role != ROLE_SUPERADMIN) {
		return "", fmt.Errorf("access denied: only Principal or SuperAdmin can anchor Merkle hashes")
	}

	if !vc.IsPrincipalSigned {
		return "", fmt.Errorf("credential is not yet ready for anchoring (needs Principal Approval first)")
	}

	if vc.IsAnchored {
		return vc.PolygonTxId, fmt.Errorf("credential already anchored on Polygon: %s", vc.PolygonTxId)
	}

	// 2. Process Anchoring
	// The 'signature' parameter here is provided by the Bridge/Principal as proof
	// that the transaction has been prepared for the Polygon AnchorStore contract.
	vc.IsAnchored = true
	vc.PolygonTxId = signature // We temporarily use the provided signature/ID as the anchor ref

	// 3. Audit & Event
	// This event is picked up by the Off-Chain Bridge to finalize the Polygon transaction
	c.writeAuditLog(ctx, vc.Id, "POLYGON_ANCHOR", fmt.Sprintf("Merkle Hash %s anchored to Polygon", vc.Proof.ContentHash))

	eventPayload := map[string]string{
		"credentialId": vc.Id,
		"contentHash":  vc.Proof.ContentHash,
		"issuerDid":    vc.Issuer,
		"status":       "ANCHOR_PENDING",
	}
	payloadBytes, _ := json.Marshal(eventPayload)
	ctx.GetStub().SetEvent("CredentialAnchorRequested", payloadBytes)

	return vc.Id, nil
}

// @notice MerklehashAchoredConfirmation responds to the Web3 off-chain Bridge to verify receipt of EVM anchoring execution.
// @dev Confirms the underlying Document hash physically arrived on the Polygon mapping state, appending the live global TxHash mapping.
// @param ctx The operational transaction context interface.
// @param credentialId The specific targeted Document/Credential mapping key for completion.
// @param polygonTxHash The final transaction receipt hash originating from internal execution in the public Smart Contract block.
// @return string Returning credential ID to signal completion handling.
// @return error Discarding event tracking when unauthorized actor mimics Oracle access incorrectly.
func (c *AcademicCertContract) MerklehashAchoredConfirmation(ctx contractapi.TransactionContextInterface, credentialId string, polygonTxHash string) (string, error) {
	// 1. Access Control: Only a Principal (or Superadmin/Bridge) can confirm anchoring
	role, _, _ := ctx.GetClientIdentity().GetAttributeValue("role")
	if role != ROLE_PRINCIPAL && role != ROLE_SUPERADMIN {
		return "", fmt.Errorf("access denied: only Principal or SuperAdmin can confirm anchoring")
	} // over here we can also add a check to see if the credential is signed by the principal

	// 2. Fetch the corresponding credential
	ledgerKey := "urn:did:kbc:" + credentialId
	recordBytes, err := ctx.GetStub().GetState(ledgerKey)
	if err != nil || recordBytes == nil {
		return "", fmt.Errorf("credential not found for id: %s", credentialId)
	}

	var vc VerifiableCredential
	if err := json.Unmarshal(recordBytes, &vc); err != nil {
		return "", fmt.Errorf("failed to unmarshal credential: %v", err)
	}

	// 3. Update the credential with the actual Polygon TxHash
	vc.IsAnchored = true
	vc.PolygonTxId = polygonTxHash

	newBytes, _ := json.Marshal(vc)
	err = ctx.GetStub().PutState(ledgerKey, newBytes)
	if err != nil {
		return "", fmt.Errorf("failed to update anchoring status in CouchDB: %v", err)
	}

	// 4. Audit & Event
	c.writeAuditLog(ctx, vc.Id, "POLYGON_ANCHOR_CONFIRMED", fmt.Sprintf("Document officially anchored on Polygon at Tx: %s", polygonTxHash))

	eventPayload := map[string]string{
		"credentialId":  vc.Id,
		"contentHash":   vc.Proof.ContentHash,
		"polygonTxHash": polygonTxHash,
		"status":        "ANCHOR_CONFIRMED",
	}
	payloadBytes, _ := json.Marshal(eventPayload)
	ctx.GetStub().SetEvent("CredentialAnchorConfirmed", payloadBytes)

	return vc.Id, nil
}

func main() {
	chaincode, err := contractapi.NewChaincode(&AcademicCertContract{})
	if err != nil {
		log.Panicf("Error creating chaincode: %v", err)
	}
	if err := chaincode.Start(); err != nil {
		log.Panicf("Error starting chaincode: %v", err)
	}
}

// // SPDX-License-Identifier: MIT
// pragma solidity ^0.8.20;

// import "@openzeppelin/contracts/access/Ownable.sol";

// /**
//  * @title JustifAi AnchorStore
//  * @dev Stores Merkle Content Hashes (anchors) from Hyperledger Fabric for cross-chain verification.
//  */
// contract AnchorStore is Ownable {

//     struct AnchorRecord {
//         string credentialId;    // The URN DID from Fabric (e.g., urn:did:kbc:DOC001)
//         bytes32 contentHash;    // The deterministic Merkle hash of the document
//         uint256 timestamp;      // When it was anchored on-chain
//         address anchoredBy;     // The address of the Fabric bridge/relayer
//     }

//     // Mapping from Fabric credentialId to AnchorRecord
//     mapping(string => AnchorRecord) private anchors;

//     // Mapping to check if a hash has already been used (integrity check)
//     mapping(bytes32 => bool) public hashExists;

//     event DocumentAnchored(
//         string indexed credentialId,
//         bytes32 indexed contentHash,
//         uint256 timestamp
//     );

//     constructor() Ownable(msg.sender) {}

//     /**
//      * @notice Anchors a document hash to the public blockchain.
//      * @param _credentialId The unique ID of the document (from Fabric).
//      * @param _contentHash Hex string of the Merkle hash (converted to bytes32).
//      */
//     function anchorDocument(string calldata _credentialId, bytes32 _contentHash) external onlyOwner {
//         require(anchors[_credentialId].timestamp == 0, "AnchorStore: Document already anchored");
//         require(!hashExists[_contentHash], "AnchorStore: This content hash is already registered");

//         AnchorRecord memory newRecord = AnchorRecord({
//             credentialId: _credentialId,
//             contentHash: _contentHash,
//             timestamp: block.timestamp,
//             anchoredBy: msg.sender
//         });

//         anchors[_credentialId] = newRecord;
//         hashExists[_contentHash] = true;

//         emit DocumentAnchored(_credentialId, _contentHash, block.timestamp);
//     }

//     /**
//      * @notice Verifies if a submitted hash matches the anchored record.
//      * @param _credentialId The ID to look up.
//      * @param _submittedHash The hash to verify against the stored record.
//      * @return isValid Returns true if the hash matches.
//      */
//     function verifyDocument(string calldata _credentialId, bytes32 _submittedHash) external view returns (bool) {
//         return anchors[_credentialId].contentHash == _submittedHash;
//     }

//     /**
//      * @notice Retrieves the full anchor details.
//      */
//     function getAnchor(string calldata _credentialId) external view returns (AnchorRecord memory) {
//         require(anchors[_credentialId].timestamp != 0, "AnchorStore: Anchor not found");
//         return anchors[_credentialId];
//     }
// }
