README - Next Steps (Identity Creation)

Main file:
  {ONCHAIN_FILENAME}

What this file is:
  Pre-signed Ethereum transactions that create your Inkan identity
  on-chain. The gas fees are already covered by these transactions.

What to do:
  Broadcast the transactions in this file from an online machine.
  Send them in the order listed (nonce ascending).

Important:
  - Do not reorder the transactions.
  - Do not modify or re-sign the transactions.

----------------------------------------
How to handle key files
----------------------------------------

Files:
  - {ZIP_FILENAME}
  - {HOT_FILENAME}

At a glance:
  - Keep the ZIP secret. Keep it offline if possible.
  - Do NOT lose the ZIP. Do NOT share it.
  - The AIRGAPPED keys in the ZIP file should ideally never be on an internet-connected computer.
  - HOT signer key can be on an internet-connected computer for normal signing, but protect it carefully.

Decrypt:
  - Use "Decrypt file" in this utility when you need to open encrypted key files from the ZIP.
