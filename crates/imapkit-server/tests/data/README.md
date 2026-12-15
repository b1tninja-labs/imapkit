Throwaway certificate and key for the loopback tests of this crate, copied from `pop3kit-client/tests/data`. They were
made with openssl; the key is public: never use it for anything else. `leaf.pem` is for `127.0.0.1` and
`pop.example.test`, issued by `ca.pem`. The tests do not verify the chain: they check the transcript, not the trust.
