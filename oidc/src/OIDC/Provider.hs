{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Who a token has to be from, and what has to be true of it, for this
-- library to accept it.
module OIDC.Provider
  ( Issuer (..),
    TokenAudience (..),
    Verification (..),
    verificationFor,
  )
where

import Autodocodec
import Data.List.NonEmpty (NonEmpty (..))
import Data.Text (Text)
import qualified Data.Text as Text
import Data.Time (NominalDiffTime)
import Data.Validity
import Data.Validity.Text ()
import Data.Validity.Time ()
import GHC.Generics (Generic)
import OIDC.Algorithm

-- | An issuer, exactly as it spells itself in the @iss@ claim.
--
-- Compared as text rather than as a parsed url, because that is how an issuer
-- documents itself and how a token carries it. Two urls that a parser would
-- call equal are still two different issuers as far as this library is
-- concerned, which is the safe direction to be wrong in.
newtype Issuer = Issuer {unIssuer :: Text}
  deriving (Show, Eq, Ord, Generic)

-- | An empty issuer is no issuer: @iss@ is the name something calls itself
-- by, and nothing calls itself by nothing. Accepting one here would let a
-- caller hold a configuration that refuses every token it is ever given and
-- says nothing about why.
instance Validity Issuer where
  validate = validateIssuer

-- A binding of its own so that the mutation dropping 'genericValidate' can be
-- disabled here alone.
-- For a newtype over 'Text', 'genericValidate' asks only whether the 'Text'
-- is valid, which every 'Text' a caller can build is, so no test can tell the
-- validator without it apart.
validateIssuer :: Issuer -> Validation
validateIssuer issuer =
  mconcat
    [ genericValidate issuer,
      declare
        "the issuer is not empty"
        (not (Text.null (unIssuer issuer)))
    ]
{-# ANN validateIssuer ("DisableMutation: ListLit" :: String) #-}

instance HasCodec Issuer where
  codec = dimapCodec Issuer unIssuer codec <?> "an issuer, exactly as it spells itself"

-- | An audience, exactly as the issuer spells it in the @aud@ claim.
--
-- This is the name the issuer knows the service by, and saying it is what
-- stops a token minted for one service being replayed against another.
newtype TokenAudience = TokenAudience {unTokenAudience :: Text}
  deriving (Show, Eq, Generic)

-- | No issuer mints a token for an empty audience, so an empty one here
-- accepts nothing, in the same way an empty 'Issuer' does.
instance Validity TokenAudience where
  validate = validateTokenAudience

-- A binding of its own for the same reason as 'validateIssuer'.
validateTokenAudience :: TokenAudience -> Validation
validateTokenAudience audience =
  mconcat
    [ genericValidate audience,
      declare
        "the audience is not empty"
        (not (Text.null (unTokenAudience audience)))
    ]
{-# ANN validateTokenAudience ("DisableMutation: ListLit" :: String) #-}

instance HasCodec TokenAudience where
  codec =
    dimapCodec TokenAudience unTokenAudience codec
      <?> "a name the issuer knows this service by"

-- | Everything about an issuer that a token is checked against.
--
-- There is no key here: 'OIDC.Token.verifyToken' takes the one key the token
-- names, so that a token whose header names one key and whose signature was
-- made with another is refused rather than accepted on the strength of the
-- second. Which key that is is 'OIDC.KeySet'.
data Verification = Verification
  { verificationIssuer :: !Issuer,
    -- | A token naming any one of these is for us.
    verificationAudiences :: !(NonEmpty TokenAudience),
    -- | The algorithms this issuer is allowed to have signed with.
    --
    -- An allowlist rather than whatever the token's header asks for, so that
    -- an issuer holding both an RSA and an EC key cannot be made to verify
    -- against the weaker one by a token that says so.
    verificationAlgorithms :: !(NonEmpty Algorithm),
    -- | The longest a token from this issuer may live, measured from @iat@ to
    -- @exp@.
    --
    -- Nothing accepts whatever lifetime the issuer chose. A bound here is the
    -- only thing that makes "short-lived" mean anything: an issuer that mints
    -- a year-long token has minted a credential, and the point of federation
    -- is that there is no credential to lose.
    verificationMaxTokenLifetime :: !(Maybe NominalDiffTime),
    -- | How far out of step with the issuer's clock this one may be, applied
    -- to @exp@, @nbf@ and @iat@.
    verificationClockSkew :: !NominalDiffTime
  }
  deriving (Show, Eq, Generic)

instance Validity Verification where
  validate verification =
    mconcat
      [ genericValidate verification,
        declare
          "the clock skew is not negative"
          (verificationClockSkew verification >= 0),
        declare
          "the maximum token lifetime, where there is one, is positive"
          (all (> 0) (verificationMaxTokenLifetime verification))
      ]

-- | The settings that say to accept this issuer's tokens for this audience,
-- and nothing else about them.
--
-- A starting point to adjust rather than the whole of the type, so that a
-- field added later is one every caller is asked about by the compiler only
-- where it builds the record itself.
verificationFor :: Issuer -> TokenAudience -> NonEmpty Algorithm -> Verification
verificationFor issuer audience algorithms =
  Verification
    { verificationIssuer = issuer,
      verificationAudiences = audience :| [],
      verificationAlgorithms = algorithms,
      verificationMaxTokenLifetime = Nothing,
      verificationClockSkew = 0
    }
