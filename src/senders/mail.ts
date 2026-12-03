/**
 * Email senders for the codes, each one HTTP call to the provider's API. `from` is the sender as people will see it
 * (`"Acme <hello@acme.com>"`), on a domain the provider has verified.
 */

import { signAws, type AwsCredentials } from "./aws.ts";
import { basic, form, post, type HttpOptions, type Sender } from "./types.ts";

export interface FromOptions extends HttpOptions {
  from: string;
}

export function resend(o: FromOptions & { apiKey: string }): Sender {
  return (m) =>
    post(
      "https://api.resend.com/emails",
      {
        headers: { authorization: `Bearer ${o.apiKey}`, "content-type": "application/json" },
        body: JSON.stringify({ from: o.from, to: [m.to], subject: m.subject, text: m.text, html: m.html }),
      },
      o,
      "resend",
    );
}

export function postmark(o: FromOptions & { serverToken: string; messageStream?: string }): Sender {
  return (m) =>
    post(
      "https://api.postmarkapp.com/email",
      {
        headers: { "x-postmark-server-token": o.serverToken, "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({
          From: o.from,
          To: m.to,
          Subject: m.subject,
          TextBody: m.text,
          HtmlBody: m.html,
          MessageStream: o.messageStream ?? "outbound",
        }),
      },
      o,
      "postmark",
    );
}

export function mailgun(o: FromOptions & { apiKey: string; domain: string; region?: "us" | "eu" }): Sender {
  const host = o.region === "eu" ? "api.eu.mailgun.net" : "api.mailgun.net";
  return (m) =>
    post(
      `https://${host}/v3/${encodeURIComponent(o.domain)}/messages`,
      {
        headers: { authorization: basic("api", o.apiKey), "content-type": "application/x-www-form-urlencoded" },
        body: form({ from: o.from, to: m.to, subject: m.subject, text: m.text, html: m.html }),
      },
      o,
      "mailgun",
    );
}

export function sendgrid(o: FromOptions & { apiKey: string }): Sender {
  const from = /^(.*)<([^>]+)>\s*$/.exec(o.from);
  const sender = from ? { email: from[2]!.trim(), name: from[1]!.trim().replace(/^"|"$/g, "") || undefined } : { email: o.from };
  return (m) =>
    post(
      "https://api.sendgrid.com/v3/mail/send",
      {
        headers: { authorization: `Bearer ${o.apiKey}`, "content-type": "application/json" },
        body: JSON.stringify({
          personalizations: [{ to: [{ email: m.to }] }],
          from: sender,
          subject: m.subject,
          content: [
            { type: "text/plain", value: m.text },
            { type: "text/html", value: m.html },
          ],
        }),
      },
      o,
      "sendgrid",
    );
}

/** Amazon SES (API v2), with an access key allowed `ses:SendEmail`. */
export function ses(o: FromOptions & AwsCredentials): Sender {
  const url = `https://email.${o.region}.amazonaws.com/v2/email/outbound-emails`;
  return async (m) => {
    const body = JSON.stringify({
      FromEmailAddress: o.from,
      Destination: { ToAddresses: [m.to] },
      Content: {
        Simple: {
          Subject: { Data: m.subject, Charset: "UTF-8" },
          Body: { Text: { Data: m.text, Charset: "UTF-8" }, Html: { Data: m.html, Charset: "UTF-8" } },
        },
      },
    });
    const headers = await signAws(o, "ses", url, body, "application/json");
    return post(url, { headers, body }, o, "ses");
  };
}
