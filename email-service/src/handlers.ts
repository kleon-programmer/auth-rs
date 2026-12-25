import fs from 'fs/promises'
import express, { type Request, type Response } from 'express';
import { transporter } from './main.js';

const send_otp = async (req: Request, res: Response) => {

    const auth_key_env = process.env.MICROSERVICES_AUTHENTICATION_KEY;
    const { to, to_name, otp, auth_key } = req.body;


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
            .replace("{{otp}}", otp)
            .replace("{{expiresIn}}", "10 minutes")
            .replace("{{name}}", to_name);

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


const new_login = async (req: Request, res: Response) => {
    const auth_key_env = process.env.MICROSERVICES_AUTHENTICATION_KEY;
    const {
        to,
        to_name,
        ipAddress,
        location,
        device,
        browser,
        loginTime,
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
            .replace("{{ipAddress}}", ipAddress)
            .replace("{{location}}", location)
            .replace("{{device}}", device)
            .replace("{{browser}}", browser)
            .replace("{{loginTime}}", loginTime);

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
        ipAddress,
        attemptTime,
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
            .replace("{{ipAddress}}", ipAddress)
            .replace("{{attemptTime}}", attemptTime);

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

export {send_otp, welcome, new_login, registration_attempt}