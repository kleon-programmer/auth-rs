# Environment Configuration

This document describes the environment variables required to run **Auth
Rs**.

> \[!WARNING\] This file is an example configuration. Copy the values
> into a `.env` file and replace every placeholder with your own
> credentials and secrets.
>
> Never commit your real `.env` file to version control.

## Docker Networking

Services running in the same Docker Compose network can reach each other
using their Compose service names as hostnames.

For example: - `postgres` points to the PostgreSQL container. - `redis`
points to the Redis container. - `email-service` points to the email
microservice.

## Database · PostgreSQL

Configure the database credentials and connection URL.

``` env
DATABASE_URL=postgres://name:password@postgres:5432/database
POSTGRES_USER=name
POSTGRES_PASSWORD=password
POSTGRES_DB=database
```

  Variable              Description
  --------------------- ---------------------------------------------------
  `DATABASE_URL`        PostgreSQL connection string used by the backend.
  `POSTGRES_USER`       Database username.
  `POSTGRES_PASSWORD`   Database password.
  `POSTGRES_DB`         Database name.

## Authentication · JWT

Set a cryptographically secure secret used to sign and verify JWTs.

``` env
JWT_ENCODING_KEY=your_cryptographically_secure_secret
```

> Generate a long, random secret. Do not use the example value in a real
> environment.

## Internal Service Authentication

This secret authenticates communication between the main backend and the
email microservice. Both services must use the same value.

``` env
MICROSERVICES_AUTHENTICATION_KEY=your_cryptographically_secure_secret
```

> Keep this value private and use a strong, randomly generated secret.

## Email Microservice

Port on which the email microservice listens inside its container.

``` env
EMAIL_SERVICE_PORT=3000
```

## SMTP · Outgoing Email

Configure the SMTP provider used by the email microservice.

``` env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your_gmail_address
SMTP_PASSWORD=your_google_app_password
```

For Gmail, `SMTP_PASSWORD` must be a Google **App Password**, not your
regular Google account password. App Passwords can be generated in your
Google Account settings when the account meets Google's requirements.

  Variable          Description
  ----------------- --------------------------------------------------
  `SMTP_HOST`       SMTP server hostname.
  `SMTP_PORT`       SMTP server port.
  `SMTP_USER`       Email address used for SMTP authentication.
  `SMTP_PASSWORD`   SMTP password or provider-specific app password.

## Email Service URL

Internal URL used by the backend to send requests to the email
microservice.

``` env
EMAIL_SERVICE_URL=http://email-service:3000
```

(this is for quick testing the email service)
``` env
TEST_EMAIL=your_test_email_address
```

Keep this URL in sync with the email service name and port defined in
your Docker Compose configuration.

## Queue · Redis

Connection URL for the Redis instance used to store background jobs.

``` env
REDIS_URL=redis://redis:6379
```

Keep the hostname and port in sync with your Docker Compose
configuration.

------------------------------------------------------------------------
## Summary

```.env
# PostgreSQL
DATABASE_URL=postgres://name:password@postgres:5432/database
POSTGRES_USER=name
POSTGRES_PASSWORD=password
POSTGRES_DB=database

# JWT
JWT_ENCODING_KEY=your_cryptographically_secure_secret

# Internal Service Authentication
MICROSERVICES_AUTHENTICATION_KEY=your_cryptographically_secure_secret

# Email Microservice
EMAIL_SERVICE_PORT=3000

# SMTP Configuration
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_USER=your_gmail_address
SMTP_PASSWORD=your_google_app_password

# Email Service URL
EMAIL_SERVICE_URL=http://email-service:3000

TEST_EMAIL= your_test_email_address
# Redis
REDIS_URL=redis://redis:6379
```