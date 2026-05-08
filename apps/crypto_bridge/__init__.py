"""
crypto_bridge — Python wrapper around the clavemess_crypto pybind11 module.

Import this package; never import clavemess_crypto directly from app code.
The bridge handles:
  - Loading the .so from the configured path
  - Initialising the OpenSSL secure heap once per process
  - Providing typed Python wrappers with error translation
  - Exposing algorithm agility via Django settings
"""
