/-
  The functions of the hand-written v3 model (Model.lean, from
  scratch/nkct_v3_proof.lean) that the verified Rust code is compared with,
  verbatim. Spec.lean states that `chunk_size_ok`, `build_nonce` and
  `build_aad` compute them; Model.lean proves its theorems about them.
-/
module
prelude
public import Init.Data.Nat.Basic
public import Init.Data.List.Basic

@[expose] public section

namespace NkctV3

def V3_MAX_CHUNK_SIZE : Nat := 64 * 1024 * 1024   -- 67_108_864
def V3_TAG_LEN        : Nat := 16
def U32_BOUND         : Nat := 2^32

def validateChunkSize (chunkSize : Nat) : Bool :=
  chunkSize > 0 && chunkSize ≤ V3_MAX_CHUNK_SIZE

def u32ToBeBytes (n : Nat) : List Nat :=
  [ (n / 2^24) % 256
  , (n / 2^16) % 256
  , (n / 2^8)  % 256
  ,  n         % 256 ]

def buildNonce (prefix8 : List Nat) (counter : Nat) : List Nat :=
  prefix8 ++ u32ToBeBytes counter

def buildAad (sid16 : List Nat) (counter : Nat) (flags : Nat) : List Nat :=
  sid16 ++ u32ToBeBytes counter ++ [flags]

end NkctV3

end
