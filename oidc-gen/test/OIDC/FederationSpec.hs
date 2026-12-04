{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

module OIDC.FederationSpec (spec) where

import Control.Lens ((&), (.~), (?~))
import Crypto.JWT (claimExp, claimIss, encodeCompact)
import qualified Data.ByteString.Lazy as LB
import Data.IORef
import Data.List.NonEmpty (NonEmpty (..))
import qualified Data.Map.Strict as Map
import qualified Data.Text as Text
import qualified Data.Text.Encoding as TE
import Data.Time (addUTCTime)
import OIDC
import OIDC.TestUtils
import Test.Syd

spec :: Spec
spec = do
  let refusalIn :: Outcome -> Maybe String
      refusalIn = \case
        OutcomeRefused refusal -> Just (renderRefusal refusal)
        OutcomeNotFederated -> Nothing
        OutcomeAccepted _ -> Nothing

  let acceptedClaims :: Outcome -> Maybe Claims
      acceptedClaims = \case
        OutcomeAccepted claims -> Just claims
        OutcomeNotFederated -> Nothing
        OutcomeRefused _ -> Nothing

  describe "verificationsByIssuer" $ do
    let forIssuer issuer = verificationFor (Issuer issuer) (TokenAudience "a") (AlgorithmEdDSA :| [])

    it "keys the settings by the issuer each is about" $
      verificationsByIssuer [forIssuer "one", forIssuer "two"]
        `shouldBe` Right
          ( Map.fromList
              [ (Issuer "one", forIssuer "one"),
                (Issuer "two", forIssuer "two")
              ]
          )

    it "has no issuers at all for a service that federates with nobody" $
      verificationsByIssuer [] `shouldBe` Right Map.empty

    -- Only one of the two could ever be reached, and which one is an accident
    -- of the order they were written in.
    it "names an issuer that was configured twice" $
      verificationsByIssuer [forIssuer "one", forIssuer "two", forIssuer "one"]
        `shouldBe` Left (Issuer "one")

  describe "authenticate" $ do
    let federationWith :: IO (Maybe [JWK]) -> IO (Federation IO)
        federationWith fetch =
          newFederation (Map.singleton (verificationIssuer aVerification) (aVerification, fetch))

    it "accepts a token one of its issuers signed" $ do
      (key, publicKey) <- generateEdDSAKeyPair
      token <- signToken key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      (_, fetch) <- countedFetch (Just [publicKey])
      federation <- federationWith fetch
      outcome <- authenticate federation aNow (LB.toStrict (encodeCompact token))
      fmap claimsSubject (acceptedClaims outcome) `shouldBe` Just "//example.com/sandbox/s1"

    -- A service that answered anything else here would be telling whoever
    -- asked which issuers it trusts.
    it "says nothing about a token from an issuer it does not federate with" $ do
      (key, publicKey) <- generateEdDSAKeyPair
      token <-
        signToken key AlgorithmEdDSA $
          aClaimsSet "//example.com/sandbox/s1"
            & claimIss ?~ aStringOrURI "https://elsewhere.example.com"
      (asked, fetch) <- countedFetch (Just [publicKey])
      federation <- federationWith fetch
      outcome <- authenticate federation aNow (LB.toStrict (encodeCompact token))
      outcome `shouldBe` OutcomeNotFederated
      -- Nothing was checked, so nothing was fetched: an unknown issuer cannot
      -- be made to cost a request.
      readIORef asked `shouldReturn` 0

    it "says nothing about something that is not a token" $ do
      (_, fetch) <- countedFetch (Just [])
      federation <- federationWith fetch
      authenticate federation aNow "not a token at all"
        `shouldReturn` OutcomeNotFederated

    it "says nothing at all when it federates with nobody" $ do
      (key, _) <- generateEdDSAKeyPair
      token <- signToken key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      federation <- newFederation Map.empty
      authenticate federation aNow (LB.toStrict (encodeCompact token))
        `shouldReturn` OutcomeNotFederated

    it "refuses a token naming a key its issuer does not publish" $ do
      (key, _) <- generateEdDSAKeyPair
      other <- generateKeyNamed "another-key"
      token <- signToken key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      (_, fetch) <- countedFetch (Just [other])
      federation <- federationWith fetch
      outcome <- authenticate federation aNow (LB.toStrict (encodeCompact token))
      outcome `shouldBe` OutcomeRefused (RefusalNamesUnknownKey "the-key")

    it "refuses a token when its issuer cannot be reached for keys" $ do
      (key, _) <- generateEdDSAKeyPair
      token <- signToken key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      (_, fetch) <- countedFetch Nothing
      federation <- federationWith fetch
      outcome <- authenticate federation aNow (LB.toStrict (encodeCompact token))
      outcome `shouldBe` OutcomeRefused (RefusalNamesUnknownKey "the-key")

    it "refuses a token its issuer signed but that says nothing valid" $ do
      (key, publicKey) <- generateEdDSAKeyPair
      token <-
        signToken key AlgorithmEdDSA $
          aClaimsSet "//example.com/sandbox/s1" & claimExp .~ Nothing
      (_, fetch) <- countedFetch (Just [publicKey])
      federation <- federationWith fetch
      outcome <- authenticate federation aNow (LB.toStrict (encodeCompact token))
      outcome `shouldBe` OutcomeRefused RefusalHasNoLifetime

    -- The payload says which issuer to check against, and the rest of the
    -- token is what fails to decode, so this is the one way into that branch.
    it "refuses something naming one of its issuers that is not a signed JWT" $ do
      (key, publicKey) <- generateEdDSAKeyPair
      token <- signToken key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      payload <- case Text.splitOn "." (TE.decodeUtf8Lenient (LB.toStrict (encodeCompact token))) of
        [_, payload, _] -> pure payload
        _ -> expectationFailure "A signed token has three segments."
      (_, fetch) <- countedFetch (Just [publicKey])
      federation <- federationWith fetch
      outcome <-
        authenticate
          federation
          aNow
          (TE.encodeUtf8 (Text.intercalate "." ["!!!", payload, "!!!"]))
      refusalIn outcome `shouldBe` Just "the token is not a signed JWT: JWSError (JSONDecodeError \"Not valid base64url\")"

    -- A second refusal through the same branch, so that no single constant
    -- can stand in for the one the token was actually refused for.
    it "refuses an expired token its issuer signed" $ do
      (key, publicKey) <- generateEdDSAKeyPair
      token <- signToken key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      (_, fetch) <- countedFetch (Just [publicKey])
      federation <- federationWith fetch
      outcome <-
        authenticate federation (addUTCTime 3600 aNow) (LB.toStrict (encodeCompact token))
      refusalIn outcome `shouldBe` Just "the token does not verify: JWTExpired"

    -- RFC 7515 makes the header optional, and an issuer that publishes one
    -- key has already said which key signed its tokens. Refusing these would
    -- mean refusing every token such an issuer mints.
    it "accepts a token whose header names no key when its issuer publishes one" $ do
      (key, publicKey) <- generateEdDSAKeyPair
      token <- signTokenNamingNoKey key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      (_, fetch) <- countedFetch (Just [publicKey])
      federation <- federationWith fetch
      outcome <- authenticate federation aNow (LB.toStrict (encodeCompact token))
      fmap claimsSubject (acceptedClaims outcome) `shouldBe` Just "//example.com/sandbox/s1"

    it "refuses a token whose header names no key when its issuer publishes two" $ do
      (key, publicKey) <- generateEdDSAKeyPair
      (_, anotherPublicKey) <- generateEdDSAKeyPair
      token <- signTokenNamingNoKey key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      (_, fetch) <- countedFetch (Just [publicKey, anotherPublicKey])
      federation <- federationWith fetch
      outcome <- authenticate federation aNow (LB.toStrict (encodeCompact token))
      outcome `shouldBe` OutcomeRefused RefusalNamesNoKey

    -- One fetch for a hundred requests, and the keys stay held: the whole
    -- point of the key set being part of the federation rather than of a
    -- request.
    it "asks an issuer for its keys once across many tokens" $ do
      (key, publicKey) <- generateEdDSAKeyPair
      token <- signToken key AlgorithmEdDSA (aClaimsSet "//example.com/sandbox/s1")
      (asked, fetch) <- countedFetch (Just [publicKey])
      federation <- federationWith fetch
      let bytes = LB.toStrict (encodeCompact token)
      _ <- authenticate federation aNow bytes
      _ <- authenticate federation aNow bytes
      _ <- authenticate federation aNow bytes
      readIORef asked `shouldReturn` 1
