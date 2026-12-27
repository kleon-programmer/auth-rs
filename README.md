# Auth Rs
### Authentication project built in Rust, with microservices and Docker.

### Warning: this project is still in development.

**Auth Rs** is a personal learning project developed to explore Rust backend development, authentication systems, database, and microservice architectures.
The main goal is to gain practical experience with modern backend technologies, database managment and comunication between independent services.

## Tech Stack
### Main backend (authentication) 
![Rust](https://img.shields.io/badge/Rust-%23000000.svg?style=for-the-badge&logo=rust&logoColor=white) ![Axum](https://img.shields.io/badge/Axum-%23E6522C.svg?style=for-the-badge&logo=rust&logoColor=white) ![Tokio](https://img.shields.io/badge/Tokio-%23000000.svg?style=for-the-badge&logo=rust&logoColor=white)
* **Rust**: Systems programming language used as the main language for developing the authentication backend.
* **Axum**: Asynchronous framework for Rust for building HTTP servers and APIs.
* **Tokio**: Asynchronous runtime for Rust, used to handle concurrency and background tasks.
<br>

### Email microservice (for sending emails to specific users) 
![Node.js](https://img.shields.io/badge/Node.js-%235FA04E.svg?style=for-the-badge&logo=nodedotjs&logoColor=white) ![Express](https://img.shields.io/badge/Express-%23000000.svg?style=for-the-badge&logo=express&logoColor=white) ![TypeScript](https://img.shields.io/badge/TypeScript-%233178C6.svg?style=for-the-badge&logo=typescript&logoColor=white)
* **Node**: JavaScript runtime used to run the email microservice.
* **Express**: Node.js framework used to build HTTP servers and APIs.
* **TypeScript**: Programming language used to develop the email microservice with static typing.
<br>

###  Databases
![Redis](https://img.shields.io/badge/Redis-%23DC382D.svg?style=for-the-badge&logo=redis&logoColor=white) ![PostgreSQL](https://img.shields.io/badge/PostgreSQL-%23336791.svg?style=for-the-badge&logo=postgresql&logoColor=white)
* **Redis**: In-memory database used for storing and managing background job queues.
* **PostgreSQL**: Relational database used for storing and managing persistent application data like user authentication data.
<brt>

### Reverse proxy
![Nginx](https://img.shields.io/badge/Nginx-%23009639.svg?style=for-the-badge&logo=nginx&logoColor=white)
- **Nginx**: Reverse proxy used to route incoming HTTP requests to backend services.


### Container managment
![Docker](https://img.shields.io/badge/Docker-%232496ED.svg?style=for-the-badge&logo=docker&logoColor=white)
- **Docker**: Containerization platform used to run and manage application services in isolated containers.


___

## Getting Started

### Prerequisites
- Docker
- Docker Compose

### Environment Variables

Create a `.env` file in the project root and configure the required environment variables.

You can use `ENVIRONMENT.md` as a reference.

After configuring the environment variables, start the application by running:

```bash
docker compose up --build
```
Since this is the first run, Docker may take a few minutes to download the required images, build the containers, and install dependencies.

<br>

### Verify Services
To check whether all containers are running correctly:

```bash
docker compose ps
```
To inspect the logs of all services:
```bash
docker compose logs -f
```


**2. Project Structure**
* backend: contains the main backend source code (rust)
* email-service: contains the email service source code (node TypeScript)
* nginx: contains the nginx configuration
* database: contains the database sql configuration (only run the main.sql file)


**3. Architecture**

- Rust / Axum: handles authentication requests.
- PostgreSQL: stores persistent application data.
- Redis: manages background job queues.
- Rust Worker: processes queued jobs.
- Email Service: handles outgoing emails.
- Nginx: routes incoming HTTP requests.


MIT LICENSE

Copyright (c) 2026 Kleon