use std::env;

use argon2::{Algorithm, Argon2, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, TokenData, Validation, decode, encode};
use rand::{TryRng,rngs::SysRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub enum HashType {
    SHA256,
    ARGON2ID,
}
pub struct RefreshTokenParts {
    pub id: String,
    pub token: String,
}
pub struct MagicLinkTokenParts {
    pub id: String,
    pub token: String,
}

#[derive(Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: usize,
    pub for_email_verification: bool,
    pub iat: usize,

}

pub struct HashService {}
pub struct JwtService {}
pub struct MagicLinkService {}
impl HashService {
    pub fn hash_raw(raw_string: &String, hash_type: HashType) -> Result<String, ()> {
        let raw_string_bytes = raw_string.as_bytes();
        match hash_type {
            HashType::ARGON2ID => {
                let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, Default::default());
                let hashed_password = argon.hash_password(raw_string_bytes);
                if hashed_password.is_ok() {
                    return Ok(hashed_password.unwrap().to_string());
                } else {
                    return Err(());
                }
            }
            HashType::SHA256 => {
                let mut hasher = Sha256::new();

                hasher.update(raw_string_bytes);
                let result = hasher.finalize();
                let hash = hex::encode(result);
                return Ok(hash);
            }
        }
    }
    pub fn check_hash(raw_string: &String, hashed_string: &String, hash_type: HashType) -> bool {
        let raw_string_bytes = raw_string.as_bytes();

        match hash_type {
            HashType::ARGON2ID => {
                let argon = Argon2::new(
                    argon2::Algorithm::Argon2id,
                    Version::V0x13,
                    Default::default(),
                );

                let hashed = PasswordHash::new(hashed_string).unwrap();

                let is_valid = argon.verify_password(raw_string_bytes, &hashed).is_ok();

                return is_valid;
            }
            HashType::SHA256 => {
                let hashed_token = Self::hash_raw(raw_string, HashType::SHA256).unwrap();

                if hashed_token == *hashed_string {
                    return true;
                }
                return false;
            }
        }
    }

    pub fn break_down_token(token: &String) -> Result<RefreshTokenParts, ()> {
        let (id, token) = token.split_once("@::$").ok_or(())?;

        return Ok(RefreshTokenParts {
            id: id.to_string(),
            token: token.to_string(),
        });
    }
    pub fn format_refresh_token(parts: RefreshTokenParts) -> String {
        let formatted_token = format!("{}@::${}", parts.id, parts.token);
        return formatted_token;
    }
    pub fn generate_refresh_token() -> String {
        let mut bytes = [0u8; 32];
        SysRng.try_fill_bytes(&mut bytes).unwrap();

        let encoded_hex_bytes = hex::encode(bytes);

        return encoded_hex_bytes;
    }

}

impl JwtService {
    pub fn generate_token(user_id: &String, for_email_verification: bool) -> Result<String, jsonwebtoken::errors::Error> {
        let now = Utc::now();
        let expiration: usize = (now + Duration::minutes(15)).timestamp() as usize;

        let secret: String = env::var("JWT_ENCODING_KEY").unwrap();
        let encoding_key = EncodingKey::from_secret(secret.as_bytes()).unwrap();

        let claims = Claims {
            sub: user_id.clone(),
            exp: expiration,
            for_email_verification: for_email_verification,
            iat: now.timestamp() as usize,
        };
        let token = encode(&Header::default(), &claims, &encoding_key);

        return token;
    }

    pub fn validate_token(token: &String) -> Result<TokenData<Claims>, ()> {
        let secret = env::var("JWT_ENCODING_KEY").unwrap();
        let decoding_key = DecodingKey::from_secret(secret.as_bytes()).unwrap();

        let mut validation = Validation::default();
        validation.validate_exp = false;

        let token_data = decode::<Claims>(&token, &decoding_key, &validation);

        match token_data {
            Err(_) => {
                return Err(());
            }
            Ok(data) => {
                return Ok(data);
            }
        }
    }

    pub fn is_expired(token: &Claims) -> bool {
        let now = Utc::now().timestamp() as usize;

        if token.exp <= now {
            return true;
        }

        return false;
    }

    pub fn from_header(header: &String) -> Result<String, ()> {
        let token = header.strip_prefix("Bearer");
        if token.is_none() {
            return Err(());
        } else {
            return Ok(token.unwrap().to_string());
        }
    }
}

pub enum MagicLinkType {
    PasswordReset,
    EmailVerification
}

impl MagicLinkService {
    pub fn to_url (token: &String, magic_link_type_type: MagicLinkType) -> String{
        let endpoint = match magic_link_type_type {
            MagicLinkType::EmailVerification => {
                "verify-email".to_string()
            }
            MagicLinkType::PasswordReset => {
                "reset-password".to_string()
            }
        };

        let url = format!("{}/auth/{}/{}",
        "http://localhost:3749".to_string(),
        endpoint,
        token
    );
    return url;
    }

    pub fn generate_magic_token() -> String {
        let mut bytes = [0u8; 48];
        SysRng.try_fill_bytes(&mut bytes).unwrap();

        return hex::encode(bytes);
    }
    pub fn compose_parts(token: &String, token_id: &String) -> String{
        let formatted = format!("{}.{}", token_id, token);
        let encoded = URL_SAFE_NO_PAD.encode(formatted);
        return encoded;
    }

    pub fn break_down_token(token: &String)-> Result<MagicLinkTokenParts, ()> {
        let decoded = URL_SAFE_NO_PAD.decode(token);
        if decoded.is_err() {
            return Err(())
        }

        let formatted = String::from_utf8(decoded.unwrap());
        if formatted.is_err() {
            return Err(())
        }
        let result_splitted = formatted.as_ref().unwrap()
        .split_once('.');

        if result_splitted.is_none() {
            return Err(())
        }
        let _ = Uuid::parse_str(result_splitted.as_ref().unwrap().0).map_err(|_| ())?;

        let parts = MagicLinkTokenParts {
            id: result_splitted.as_ref().unwrap().0.to_string(),
            token: result_splitted.unwrap().1.to_string()
        };

        return Ok(parts);
    }
}