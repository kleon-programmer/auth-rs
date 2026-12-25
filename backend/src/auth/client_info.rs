use axum::http::{HeaderMap, request};

use crate::auth::types::{ClientInfo, GeoResponse};

pub async fn get_client_info(headers: &HeaderMap) -> ClientInfo {
    let ip_address = headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("Unknown")
        .to_string();

    let user_agent = headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("Unknown")
        .to_string();

    // get location by ip address

    let location_res = reqwest::Client::new()
        .get("https://ip-info.com/json_lite")
        .query(&[("ip", ip_address.as_str())])
        .send()
        .await;


    let location;
    if location_res.is_err() || ip_address == "Unknown" {
        location = "Unknown".to_string();
    } else {
        match location_res.unwrap().json::<GeoResponse>().await {
            Ok(data) => {
                let city = data.city.unwrap_or("Unknown".to_string());
                let country = data.country_code.unwrap_or("Unknown".to_string());

                location = format!("{}, {}", city, country);
            }
            Err(_) => location = "Unknown".to_string(),
        }
    }

    let parser = woothee::parser::Parser::new();
    let parsed = parser.parse(&user_agent);

    match parsed {
        None => {}
        Some(info) => {
            return ClientInfo {
                ip_address,
                user_agent: user_agent.to_string(),
                location: location,
                browser: info.name.to_string(),
                device: info.category.to_string(),
            };
        }
    }
    ClientInfo {
        ip_address,
        user_agent,
        location: location,
        browser: "Unknown".to_string(),
        device: "Unknown".to_string(),
    }
}
