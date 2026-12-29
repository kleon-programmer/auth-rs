import express, { type Request, type Response } from 'express';
import { json } from 'node:stream/consumers';
import { new_login, registration_attempt, send_magic_link, send_password_reset, test, welcome } from './handlers.js';
import nodemailer from 'nodemailer';
import fs from 'fs/promises'


const app = express();
const PORT = process.env.PORT || 3000;
app.use(express.json());

const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT),
    secure: process.env.SMTP_PORT === "465",
    auth:{
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
    }
});

app.post("/send/magic-link/", send_magic_link)
app.post("/send/password-reset", send_password_reset)
app.post("/send/welcome", welcome)
app.post("/send/registration-attempt", registration_attempt)
app.post("/send/new-login-detected", new_login)
app.post("/test/",test)

//
app.listen(3000, "0.0.0.0", () => {
    console.log("Started Server");
});


export {transporter}