use std::env;

use argon2::{Algorithm, Argon2, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use chrono::{Duration, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, TokenData, Validation, decode, encode};
use rand::{RngExt, TryRng, rand_core::UnwrapErr, rngs::SysRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub enum HashType {
    SHA256,
    ARGON2ID,
}
pub struct RefreshTokenParts {
    pub id: String, 
    pub token: String
}

#[derive(Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: usize,
    pub iat: usize,
}

pub struct HashService {} pub struct JwtService {} pub struct OtpService;

impl HashService {
    pub fn hash_raw(raw_string: &String, hash_type: HashType) -> Result<String, ()> {
        let raw_string_bytes = raw_string.as_bytes();
        match hash_type {
            HashType::ARGON2ID => {
                let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, Default::default());
                let hashed_password = argon.hash_password(raw_string_bytes);
                if hashed_password.is_ok() {
                    return Ok(hashed_password.unwrap().to_string())
                } else {
                    return Err(())
                }

            }
            HashType::SHA256 => {
                let mut hasher = Sha256::new();

                hasher.update(raw_string_bytes);
                let result = hasher.finalize();
                let hash = hex::encode(result);
                return Ok(hash)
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

    pub fn break_down_token(token: & String) -> Result<RefreshTokenParts, ()>{
        let (id, token) = token.split_once("@::$").ok_or(())?;

        return Ok( RefreshTokenParts {
            id: id.to_string(),
            token: token.to_string()
        })
    }
    pub fn format_refresh_token(parts: RefreshTokenParts) -> String {
        let formatted_token = format!("{}@::${}", parts.id, parts.token);
        return formatted_token;
    }
    pub fn generate_refresh_token () -> String {
        let mut bytes = [0u8; 32];
        SysRng.try_fill_bytes(&mut bytes).unwrap();

        let encoded_hex_bytes = hex::encode(bytes);

        return encoded_hex_bytes;
    }
}


impl JwtService {
    pub fn generate_token(user_id: &String) -> Result<String, jsonwebtoken::errors::Error> {
        let now = Utc::now();
        let expiration: usize = (now + Duration::minutes(15)).timestamp() as usize;
        
        let secret: String = env::var("JWT_ENCODING_KEY").unwrap();
        let encoding_key = EncodingKey::from_secret(secret.as_bytes()).unwrap();

        let claims = Claims {
             sub: user_id.clone(),
             exp: expiration,
             iat: now.timestamp() as usize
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
            Err(_)=>{
                return Err(());
            }
            Ok(data)=>{
                return Ok(data);
            }
        }
    }

    pub fn is_expired (token: & Claims) -> bool {
        let now = Utc::now().timestamp() as usize;

        if token.exp <= now {
            return true;
        }

        return false;
    }

    pub fn from_header (header: &String) -> Result<String, ()> {
        let token =  header.strip_prefix("Bearer");
        if token.is_none() {
            return Err(())
        } else {
            return Ok(token.unwrap().to_string());
        }
    }

}

impl OtpService {
    pub fn generate_otp ()->String{
        let mut rng= UnwrapErr(SysRng);
        let otp = rng.random_range(1111..=9999);
        return otp.to_string();
    }
}