const { expect } = require("chai");
const { ethers } = require("hardhat");
const { execFileSync } = require("node:child_process");
const path = require("node:path");

describe("ScamKavachEvidenceRegistry (Local EVM Security & Compatibility Suite)", function () {
  async function deployRegistry() {
    const [owner, otherUser] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("ScamKavachEvidenceRegistry");
    const registry = await Factory.deploy();
    await registry.waitForDeployment();
    return { registry, owner, otherUser, address: await registry.getAddress() };
  }

  it("registers a valid bytes32 digest and emits exact EvidenceAnchored event fields", async function () {
    const { registry, owner } = await deployRegistry();
    const digest = ethers.sha256(ethers.toUtf8Bytes('{"reportId":"scan-001","severity":"HIGH"}'));

    const tx = await registry.connect(owner).anchorEvidence(digest);
    const receipt = await tx.wait();
    const block = await ethers.provider.getBlock(receipt.blockNumber);

    expect(receipt.status).to.equal(1);

    const parsedLogs = receipt.logs
      .map((l) => {
        try {
          return registry.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .filter(Boolean);

    expect(parsedLogs).to.have.lengthOf(1);
    const ev = parsedLogs[0];
    expect(ev.name).to.equal("EvidenceAnchored");
    expect(ev.args.evidenceHash).to.equal(digest);
    expect(ev.args.submitter).to.equal(owner.address);
    expect(Number(ev.args.anchoredAt)).to.equal(Number(block.timestamp));
    expect(Number(ev.args.blockNumber)).to.equal(receipt.blockNumber);

    const [anchored, submitter, anchoredAt, blockNum] = await registry.verifyEvidence(digest);
    expect(anchored).to.equal(true);
    expect(submitter).to.equal(owner.address);
    expect(Number(anchoredAt)).to.equal(Number(block.timestamp));
    expect(Number(blockNum)).to.equal(receipt.blockNumber);
  });

  it("rejects zero digest (bytes32(0)) with InvalidEvidenceHash custom error", async function () {
    const { registry } = await deployRegistry();
    await expect(registry.anchorEvidence(ethers.ZeroHash)).to.be.revertedWithCustomError(
      registry,
      "InvalidEvidenceHash"
    );
  });

  it("rejects duplicate evidence from both original submitter and any other caller cleanly", async function () {
    const { registry, owner, otherUser } = await deployRegistry();
    const digest = ethers.sha256(ethers.toUtf8Bytes("duplicate-test-report"));

    await registry.connect(owner).anchorEvidence(digest);
    const [, firstSubmitter, firstTs] = await registry.verifyEvidence(digest);

    await expect(registry.connect(owner).anchorEvidence(digest))
      .to.be.revertedWithCustomError(registry, "EvidenceAlreadyAnchored")
      .withArgs(digest, firstSubmitter, firstTs);

    await expect(registry.connect(otherUser).anchorEvidence(digest))
      .to.be.revertedWithCustomError(registry, "EvidenceAlreadyAnchored")
      .withArgs(digest, firstSubmitter, firstTs);
  });

  it("returns unanchored defaults cleanly on unknown or modified report digests", async function () {
    const { registry } = await deployRegistry();
    const originalDigest = ethers.sha256(ethers.toUtf8Bytes("original-report"));
    const modifiedDigest = ethers.sha256(ethers.toUtf8Bytes("tampered-report"));

    await registry.anchorEvidence(originalDigest);

    const [okOrig] = await registry.verifyEvidence(originalDigest);
    expect(okOrig).to.equal(true);

    const [okTampered, submitter, ts, blk] = await registry.verifyEvidence(modifiedDigest);
    expect(okTampered).to.equal(false);
    expect(submitter).to.equal(ethers.ZeroAddress);
    expect(Number(ts)).to.equal(0);
    expect(Number(blk)).to.equal(0);
  });

  it("rejects unauthorized ETH value transfers and unknown calldata (no permissive fallback)", async function () {
    const { registry, owner, address } = await deployRegistry();
    const digest = ethers.sha256(ethers.toUtf8Bytes("nonpayable-check"));

    // anchorEvidence is nonpayable: attaching ETH must revert
    await expect(
      owner.sendTransaction({
        to: address,
        data: registry.interface.encodeFunctionData("anchorEvidence", [digest]),
        value: ethers.parseEther("0.01"),
      })
    ).to.be.reverted;

    // Arbitrary ETH or unknown function selector must revert
    await expect(
      owner.sendTransaction({
        to: address,
        data: "0xdeadbeef",
        value: 0,
      })
    ).to.be.reverted;
  });

  it("matches backend Python selectors, topic0, and ABI decoding identically", async function () {
    const { registry, owner } = await deployRegistry();
    const iface = registry.interface;

    const anchorSelector = iface.getFunction("anchorEvidence").selector;
    const verifySelector = iface.getFunction("verifyEvidence").selector;
    const eventTopic = iface.getEvent("EvidenceAnchored").topicHash;

    const pyData = JSON.parse(
      execFileSync(
        path.join(process.cwd(), "backend/.venv/bin/python"),
        [
          "-c",
          [
            "import json, sys",
            'sys.path.insert(0, "backend")',
            "from app.core.blockchain_evidence import ANCHOR_EVIDENCE_SELECTOR, VERIFY_EVIDENCE_SELECTOR, EVIDENCE_ANCHORED_TOPIC0, encode_anchor_calldata, encode_verify_calldata, decode_verify_result",
            "d = '0x' + 'ab'*32",
            "print(json.dumps({",
            "  'anchorSelector': '0x' + ANCHOR_EVIDENCE_SELECTOR,",
            "  'verifySelector': '0x' + VERIFY_EVIDENCE_SELECTOR,",
            "  'topic0': EVIDENCE_ANCHORED_TOPIC0,",
            "  'anchorCalldata': encode_anchor_calldata(d),",
            "  'verifyCalldata': encode_verify_calldata(d),",
            "}))",
          ].join("\n"),
        ],
        { encoding: "utf8" }
      ).trim()
    );

    expect(anchorSelector).to.equal(pyData.anchorSelector);
    expect(verifySelector).to.equal(pyData.verifySelector);
    expect(eventTopic).to.equal(pyData.topic0);

    const sampleDigest = "0x" + "ab".repeat(32);
    expect(iface.encodeFunctionData("anchorEvidence", [sampleDigest])).to.equal(
      pyData.anchorCalldata
    );
    expect(iface.encodeFunctionData("verifyEvidence", [sampleDigest])).to.equal(
      pyData.verifyCalldata
    );

    // Execute Python-encoded calldata live on local EVM and decode raw return bytes via Python decoder
    const tx = await owner.sendTransaction({
      to: await registry.getAddress(),
      data: pyData.anchorCalldata,
    });
    const rcpt = await tx.wait();
    expect(rcpt.status).to.equal(1);

    const rawVerifyRet = await ethers.provider.call({
      to: await registry.getAddress(),
      data: pyData.verifyCalldata,
    });

    const pyDecoded = JSON.parse(
      execFileSync(
        path.join(process.cwd(), "backend/.venv/bin/python"),
        [
          "-c",
          [
            "import json, sys",
            'sys.path.insert(0, "backend")',
            "from app.core.blockchain_evidence import decode_verify_result",
            "anchored, submitter, ts, blk = decode_verify_result(sys.argv[1])",
            "print(json.dumps({'anchored': anchored, 'submitter': submitter, 'ts': ts, 'blk': blk}))",
          ].join("\n"),
          rawVerifyRet,
        ],
        { encoding: "utf8" }
      ).trim()
    );

    expect(pyDecoded.anchored).to.equal(true);
    expect(pyDecoded.submitter).to.equal(owner.address.toLowerCase());
    expect(pyDecoded.blk).to.equal(rcpt.blockNumber);
  });

  it("matches frontend wallet calldata builder end-to-end on local EVM", async function () {
    const { registry, owner } = await deployRegistry();
    const contractAddr = await registry.getAddress();

    // Dynamic ESM import of browser utility under Node 24 strip-types
    const tsUtil = await import("../../src/utils/blockchainEvidence.ts");
    const canonicalDigest = await tsUtil.sha256HexUtf8('{"schemaVersion":"scam-kavach.evidence-report.v1"}');
    const feAnchorData = tsUtil.encodeAnchorCalldata(canonicalDigest);
    const feVerifyData = tsUtil.encodeVerifyCalldata(canonicalDigest);

    // Calldata size must strictly be 4-byte selector + 32-byte digest = 36 bytes
    expect(ethers.getBytes(feAnchorData).length).to.equal(36);
    expect(feAnchorData).to.equal(
      registry.interface.encodeFunctionData("anchorEvidence", [canonicalDigest])
    );

    // Run full EIP-1193 wallet adapter over local Hardhat EVM (reporting 0x13882 to mock Amoy switch)
    const walletRes = await tsUtil.anchorWithBrowserWallet({
      provider: {
        async request({ method, params }) {
          if (method === "eth_requestAccounts" || method === "eth_accounts") {
            return [owner.address];
          }
          if (method === "eth_chainId") {
            return tsUtil.POLYGON_AMOY_CHAIN_HEX;
          }
          if (method === "eth_call") {
            return ethers.provider.call(params[0]);
          }
          if (method === "eth_sendTransaction") {
            const txReq = params[0];
            const sent = await owner.sendTransaction({
              to: txReq.to,
              data: txReq.data,
            });
            return sent.hash;
          }
          if (method === "eth_getTransactionReceipt") {
            const r = await ethers.provider.getTransactionReceipt(params[0]);
            return r
              ? {
                  status: r.status === 1 ? "0x1" : "0x0",
                  to: r.to,
                  blockNumber: "0x" + r.blockNumber.toString(16),
                  logs: (r.logs || []).map((l) => ({
                    address: l.address,
                    topics: Array.from(l.topics || []),
                  })),
                }
              : null;
          }
          return null;
        },
      },
      contractAddress: contractAddr,
      digest: canonicalDigest,
      userConsent: true,
      privacyAcknowledged: true,
      pollIntervalMs: 1,
      maxPollAttempts: 3,
    });

    expect(walletRes.anchored).to.equal(true);
    expect(walletRes.status).to.equal("anchored");
    expect(walletRes.submitter).to.equal(owner.address.toLowerCase());

    const rawVerify = await ethers.provider.call({ to: contractAddr, data: feVerifyData });
    const decodedFe = tsUtil.decodeVerifyEvidenceHex(rawVerify);
    expect(decodedFe.anchored).to.equal(true);
    expect(decodedFe.submitter).to.equal(owner.address.toLowerCase());
  });

  it("enforces zero PII/string types in contract ABI and stores zero raw scam text in EVM slots", async function () {
    const { registry, owner, address } = await deployRegistry();

    // 1. Inspect compiled ABI parameter & output types cleanly
    for (const fragment of registry.interface.fragments) {
      if (fragment.type === "function" || fragment.type === "event") {
        for (const param of [...(fragment.inputs || []), ...(fragment.outputs || [])]) {
          expect(param.type).to.not.equal("string");
          expect(param.type).to.not.equal("bytes");
        }
      }
    }

    // 2. Hash sensitive fake scam text off-chain cleanly and store only its digest on-chain
    const rawScamText =
      "Dear SBI customer share OTP 482910 or send UPI to scammer@ybl http://sbi-kyc-fake.invalid +919876543210";
    const digest = ethers.sha256(ethers.toUtf8Bytes(rawScamText));
    const tx = await registry.connect(owner).anchorEvidence(digest);
    const rcpt = await tx.wait();

    // 3. Inspect tx.data, logs, and exact EVM storage slots 0 & 1 for mapping _records[digest] (slot = 0)
    expect(tx.data.toLowerCase()).to.not.include("482910");
    expect(Buffer.from(tx.data.slice(2), "hex").toString("utf8")).to.not.include("scammer@ybl");

    const baseSlot = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(["bytes32", "uint256"], [digest, 0])
    );
    const slot0Val = await ethers.provider.getStorage(address, baseSlot);
    const slot1Val = await ethers.provider.getStorage(address, BigInt(baseSlot) + 1n);

    // Slot 0 packs submitter (bits 0..159) + uint64 anchoredAt (bits 160..223)
    // Slot 1 packs uint64 blockNumber (bits 0..63) + bool exists (bits 64..71 = 0x01)
    expect(slot0Val.toLowerCase()).to.include(owner.address.slice(2).toLowerCase());
    const slot1Big = BigInt(slot1Val);
    expect(slot1Big & ((1n << 64n) - 1n)).to.equal(BigInt(rcpt.blockNumber));
    expect((slot1Big >> 64n) & 0xffn).to.equal(1n);

    const combinedStorageAscii =
      Buffer.from(slot0Val.slice(2), "hex").toString("utf8") +
      Buffer.from(slot1Val.slice(2), "hex").toString("utf8") +
      JSON.stringify(rcpt.logs);
    for (const secret of ["482910", "scammer@ybl", "sbi-kyc-fake", "9876543210", "Dear SBI"]) {
      expect(combinedStorageAscii).to.not.include(secret);
    }
  });

  it("anchors and verifies Privacy v2 keyed HMAC-SHA256 digests seamlessly via the same contract ABI", async function () {
    const nodeCrypto = require("node:crypto");
    const { registry, owner } = await deployRegistry();
    const commitmentKey = nodeCrypto.randomBytes(32);
    const bundleNonce = "0x" + nodeCrypto.randomBytes(32).toString("hex");
    const redactedEnvelopeJson = JSON.stringify({
      bundleNonce,
      draftCommitment: "0x" + nodeCrypto.createHmac("sha256", commitmentKey).update("SCAM_KAVACH_V2_DRAFT|d").digest("hex"),
      entitiesCommitment: "0x" + nodeCrypto.createHmac("sha256", commitmentKey).update("SCAM_KAVACH_V2_ENTITIES|e").digest("hex"),
      findingsCommitment: "0x" + nodeCrypto.createHmac("sha256", commitmentKey).update("SCAM_KAVACH_V2_FINDINGS|f").digest("hex"),
      metaCommitment: "0x" + nodeCrypto.createHmac("sha256", commitmentKey).update("SCAM_KAVACH_V2_META|m").digest("hex"),
      schemaVersion: "scam-kavach.evidence-report.v2",
      urlsCommitment: "0x" + nodeCrypto.createHmac("sha256", commitmentKey).update("SCAM_KAVACH_V2_URLS|u").digest("hex"),
    });
    const v2AnchorDigest =
      "0x" +
      nodeCrypto
        .createHmac("sha256", commitmentKey)
        .update(`SCAM_KAVACH_V2_ANCHOR|${bundleNonce}|${redactedEnvelopeJson}`)
        .digest("hex");

    const tx = await registry.connect(owner).anchorEvidence(v2AnchorDigest);
    const rcpt = await tx.wait();
    expect(rcpt.status).to.equal(1);

    const [anchored, submitter] = await registry.verifyEvidence(v2AnchorDigest);
    expect(anchored).to.equal(true);
    expect(submitter).to.equal(owner.address);
    expect(tx.data.toLowerCase()).to.not.include(commitmentKey.toString("hex"));
  });
});
