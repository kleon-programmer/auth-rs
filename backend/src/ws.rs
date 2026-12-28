use std::{collections::HashMap, sync::Arc};

use tokio::sync::{Mutex, mpsc};
use uuid::Uuid;



pub type WsConnections =
    Arc<Mutex<HashMap<Uuid, Vec<mpsc::Sender<String>>>>>;