{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The signing algorithms a token may be signed with.
module OIDC.Algorithm
  ( Algorithm (..),
    allAlgorithms,
    algorithmJoseAlg,
    renderAlgorithm,
    parseAlgorithm,
  )
where

import Autodocodec
import qualified Crypto.JOSE.JWA.JWS as JWS
import Data.List (find)
import Data.List.NonEmpty (NonEmpty (..))
import qualified Data.List.NonEmpty as NE
import Data.Text (Text)
import Data.Validity
import GHC.Generics (Generic)

-- | An algorithm a token this library will verify may be signed with.
--
-- There is no @none@ constructor and no @HS*@ constructor, so an unsigned or
-- symmetrically signed token is not something a caller can ask for. Both are
-- the same hazard: @none@ is a token anybody can mint, and a symmetric key is
-- the key that verifies as well as the key that signs, so an issuer that
-- published it in a key set would have published the power to mint tokens.
data Algorithm
  = AlgorithmEdDSA
  | AlgorithmES256
  | AlgorithmES384
  | AlgorithmES512
  | AlgorithmPS256
  | AlgorithmPS384
  | AlgorithmPS512
  | AlgorithmRS256
  | AlgorithmRS384
  | AlgorithmRS512
  deriving (Show, Eq, Enum, Bounded, Generic)

instance Validity Algorithm

-- | Written as the JOSE registry names it, which is how an issuer writes it
-- too.
instance HasCodec Algorithm where
  codec =
    stringConstCodec (NE.map (\algorithm -> (algorithm, renderAlgorithm algorithm)) allAlgorithms)
      <?> "a JSON Web Signature algorithm"

-- | Every algorithm this library will check.
--
-- Derived from 'Bounded' and 'Enum' rather than listed, so that one added to
-- the type is one this knows about without that having to be remembered.
allAlgorithms :: NonEmpty Algorithm
allAlgorithms = minBound :| drop 1 [minBound .. maxBound]

-- | The jose algorithm this is.
algorithmJoseAlg :: Algorithm -> JWS.Alg
algorithmJoseAlg = \case
  AlgorithmEdDSA -> JWS.EdDSA
  AlgorithmES256 -> JWS.ES256
  AlgorithmES384 -> JWS.ES384
  AlgorithmES512 -> JWS.ES512
  AlgorithmPS256 -> JWS.PS256
  AlgorithmPS384 -> JWS.PS384
  AlgorithmPS512 -> JWS.PS512
  AlgorithmRS256 -> JWS.RS256
  AlgorithmRS384 -> JWS.RS384
  AlgorithmRS512 -> JWS.RS512

-- | The name the JOSE registry gives this algorithm, which is what an issuer
-- puts in a token header and in its discovery document.
renderAlgorithm :: Algorithm -> Text
renderAlgorithm = \case
  AlgorithmEdDSA -> "EdDSA"
  AlgorithmES256 -> "ES256"
  AlgorithmES384 -> "ES384"
  AlgorithmES512 -> "ES512"
  AlgorithmPS256 -> "PS256"
  AlgorithmPS384 -> "PS384"
  AlgorithmPS512 -> "PS512"
  AlgorithmRS256 -> "RS256"
  AlgorithmRS384 -> "RS384"
  AlgorithmRS512 -> "RS512"

-- | The algorithm with this name, if it is one this library will verify.
--
-- Nothing for @none@ and for the @HS*@ family as much as for a name nobody
-- registered: they are all names a caller cannot act on.
parseAlgorithm :: Text -> Maybe Algorithm
parseAlgorithm name = find ((== name) . renderAlgorithm) [minBound .. maxBound]
