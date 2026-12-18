THROWAWAY TEST CREDENTIALS - not for production use.

st.crt/st.key/st.der: identity of the local test Syncthing instance used by
the host-side interop harness (vendor/host-tools/st_setup.py installs these
as the daemon cert). The phone identity (phone.crt/phone.key) is NOT here:
it is embedded in embedded/identity.h and extracted by run_host_test.sh, so
the phone's device ID stays stable across test-environment resets.

If these files are ever replaced, regenerate embedded/identity.h with
  python3 vendor/host-tools/gen_identity.py embedded/identity.h
and rebuild the app (the peer cert is pinned by the TLS server).
