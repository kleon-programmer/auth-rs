import fs from 'fs/promises'
import express, { type Request, type Response } from 'express';
import { transporter } from './main.js';

const send_magic_link = async (req: Request, res: Response) => {

    const auth_key_env = process.env.MICROSERVICES_AUTHENTICATION_KEY;
    const { to, to_name, auth_key, magic_link } = req.body;


    if (auth_key != auth_key_env) {
        return res.status(401).json({
            code: "UNAUTHORIZED"
        });
    }

    try {
        let html = await fs.readFile(
            "./src/templates/code_verification.html",
            "utf-8"
        );

        html = html
            .replace("{{expiresIn}}", "10 minutes")
            .replace("{{name}}", to_name)
            .replace("{{verificationLink}}", magic_link)
            ;

        const result = await transporter.sendMail({
            from: process.env.SMTP_FROM,
            to: to,
            subject: "Email Verification <Auth Rust>",
            html: html
        });

        if (result.accepted.length > 0) {
            return res.sendStatus(204);
        } else {
            return res.sendStatus(502);
        }

    } catch (err) {
        console.error(err);
        return res.sendStatus(500);
    }
};


const welcome = async (req: Request, res: Response) => {
    const auth_key_env = process.env.MICROSERVICES_AUTHENTICATION_KEY;
    const { to, to_name, auth_key } = req.body;

    if (auth_key != auth_key_env) {
        return res.status(401).json({
            code: "UNAUTHORIZED"
        });
    }

    try {
        let html = await fs.readFile(
            "./src/templates/welcome.html",
            "utf-8"
        );

        html = html.replace("{{name}}", to_name);

        const result = await transporter.sendMail({
            from: process.env.SMTP_FROM,
            to: to,
            subject: "Welcome to Auth Rust",
            html: html
        });

        if (result.accepted.length > 0) {
            return res.sendStatus(204);
        } else {
            return res.sendStatus(502);
        }

    } catch (err) {
        console.error(err);
        return res.sendStatus(500);
    }
};


const test = async (req: Request, res: Response) => {
    const auth_key_env = process.env.MICROSERVICES_AUTHENTICATION_KEY;
    const { auth_key } = req.body;

    if (auth_key != auth_key_env) {
        return res.status(401).json({
            code: "UNAUTHORIZED"
        });
    }

    try {
        let html = await fs.readFile(
            "./src/templates/test.html",
            "utf-8"
        );

        const result = await transporter.sendMail({
            from: process.env.SMTP_FROM,
            to: process.env.TEST_EMAIL || "",
            subject: "Test",
            html: html
        });

        if (result.accepted.length > 0) {
            return res.sendStatus(204);
        } else {
            return res.sendStatus(502);
        }

    } catch (err) {
        console.error(err);
        return res.sendStatus(500);
    }
};


const new_login = async (req: Request, res: Response) => {
    const auth_key_env = process.env.MICROSERVICES_AUTHENTICATION_KEY;
    const {
        to,
        to_name,
        ip_address,
        location,
        device,
        browser,
        login_time,
        auth_key
    } = req.body;

    if (auth_key != auth_key_env) {
        return res.status(401).json({
            code: "UNAUTHORIZED"
        });
    }

    try {
        let html = await fs.readFile(
            "./src/templates/new_login.html",
            "utf-8"
        );

        html = html
            .replace("{{name}}", to_name)
            .replace("{{ipAddress}}", ip_address)
            .replace("{{location}}", location)
            .replace("{{device}}", device)
            .replace("{{browser}}", browser)
            .replace("{{loginTime}}", login_time);

        const result = await transporter.sendMail({
            from: process.env.SMTP_FROM,
            to: to,
            subject: "New Login Detected <Auth Rust>",
            html: html
        });

        if (result.accepted.length > 0) {
            return res.sendStatus(204);
        } else {
            return res.sendStatus(502);
        }

    } catch (err) {
        console.error(err);
        return res.sendStatus(500);
    }
};


const registration_attempt = async (req: Request, res: Response) => {
    const auth_key_env = process.env.MICROSERVICES_AUTHENTICATION_KEY;

    const {
        to,
        to_name,
        email,
        ip_address,
        attempt_time,
        auth_key
    } = req.body;

    if (auth_key != auth_key_env) {
        return res.status(401).json({
            code: "UNAUTHORIZED"
        });
    }

    try {
        let html = await fs.readFile(
            "./src/templates/registration_attempt.html",
            "utf-8"
        );

        html = html
            .replace("{{name}}", to_name)
            .replace("{{email}}", email)
            .replace("{{ipAddress}}", ip_address)
            .replace("{{attemptTime}}", attempt_time);

        const result = await transporter.sendMail({
            from: process.env.SMTP_FROM,
            to: to,
            subject: "Account Registration Attempt <Auth Rust>",
            html: html
        });

        if (result.accepted.length > 0) {
            return res.sendStatus(204);
        } else {
            return res.sendStatus(502);
        }

    } catch (err) {
        console.error(err);
        return res.sendStatus(500);
    }
};

const send_password_reset = async (req: Request, res: Response) => {
    const auth_key_env = process.env.MICROSERVICES_AUTHENTICATION_KEY;
    const {
        to,
        to_name,
        auth_key,
        magic_link,
        ip_address,
        attempt_time,
        location,
        device,
        browser
    } = req.body;

    if (auth_key != auth_key_env) {
        return res.status(401).json({
            code: "UNAUTHORIZED"
        });
    }

    try {
        let html = await fs.readFile(
            "./src/templates/reset_password.html",
            "utf-8"
        );

        html = html
            .replace("{{to_name}}", to_name)
            .replaceAll("{{magic_link}}", magic_link)
            .replace("{{expires_in}}", "10 minutes")
            .replace("{{to}}", to)
            .replace("{{ip_address}}", ip_address)
            .replace("{{attempt_time}}", attempt_time)
            .replace("{{location}}", location)
            .replace("{{device}}", device)
            .replace("{{browser}}", browser);

        const result = await transporter.sendMail({
            from: process.env.SMTP_FROM,
            to: to,
            subject: "Password Reset Request <Auth Rust>",
            html: html
        });

        if (result.accepted.length > 0) {
            return res.sendStatus(204);
        } else {
            return res.sendStatus(502);
        }

    } catch (err) {
        console.error(err);
        return res.sendStatus(500);
    }
};

export {send_magic_link, welcome, new_login, registration_attempt, test,
    send_password_reset
}