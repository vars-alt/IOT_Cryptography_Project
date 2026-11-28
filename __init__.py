"""
protocol/

Stage 7+: The device-to-device (D2D) protocol logic that sits on top of
the registration primitives (devices/, blockchain/, registration_authority/):

  - key_exchange.py  -> Section 5.2 (Fig. 4): HMAC + timestamp
                        authenticated key exchange between two registered
                        IoT devices, with public keys fetched directly
                        from the blockchain (no RA involvement).
  - key_update.py    -> Section 5.3 (Fig. 5): periodic / on-demand X25519
                        key-pair rotation, authenticated with an Ed25519
                        signature and verified by the RA before the
                        smart contract is updated.
"""
