/**
 * SMS senders for the codes, each one HTTP call: three hosted providers, and an Android phone with a SIM as the
 * gateway (the open-source SMS Gateway for Android app, in its local mode on the phone's network or through its
 * cloud relay). Numbers arrive in E.164.
 */

import { signAws, type AwsCredentials } from "./aws.ts";
import { basic, form, post, type HttpOptions, type Sender } from "./types.ts";

/** Twilio: from a number of the account, or a Messaging Service (which picks the number). */
export function twilio(o: HttpOptions & { accountSid: string; authToken: string; from?: string; messagingServiceSid?: string }): Sender {
  if (!o.from && !o.messagingServiceSid) throw new Error("twilio: from or messagingServiceSid is needed");
  return (m) =>
    post(
      `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(o.accountSid)}/Messages.json`,
      {
        headers: { authorization: basic(o.accountSid, o.authToken), "content-type": "application/x-www-form-urlencoded" },
        body: form({ To: m.to, From: o.from, MessagingServiceSid: o.messagingServiceSid, Body: m.text }),
      },
      o,
      "twilio",
    );
}

/** Vonage's SMS API. It answers 200 with a status per message, so the status is read from the body. */
export function vonage(o: HttpOptions & { apiKey: string; apiSecret: string; from: string }): Sender {
  return async (m) => {
    try {
      const res = await (o.fetch ?? fetch)("https://rest.nexmo.com/sms/json", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form({ api_key: o.apiKey, api_secret: o.apiSecret, from: o.from, to: m.to.replace(/^\+/, ""), text: m.text, type: "unicode" }),
        signal: AbortSignal.timeout(o.timeoutMs ?? 15_000),
      });
      const body = (await res.json().catch(() => null)) as { messages?: { status?: string; "error-text"?: string }[] } | null;
      const first = body?.messages?.[0];
      if (res.ok && first?.status === "0") return { ok: true };
      return { ok: false, reason: `vonage: ${first?.["error-text"] ?? res.statusText}`, status: res.status };
    } catch {
      return { ok: false, reason: "vonage: network" };
    }
  };
}

/** Amazon SNS's Publish to a number, with an access key allowed `sns:Publish`. */
export function sns(o: HttpOptions & AwsCredentials & { senderId?: string }): Sender {
  const url = `https://sns.${o.region}.amazonaws.com/`;
  return async (m) => {
    const fields: Record<string, string> = { Action: "Publish", Version: "2010-03-31", PhoneNumber: m.to, Message: m.text };
    fields["MessageAttributes.entry.1.Name"] = "AWS.SNS.SMS.SMSType";
    fields["MessageAttributes.entry.1.Value.DataType"] = "String";
    fields["MessageAttributes.entry.1.Value.StringValue"] = "Transactional";
    if (o.senderId) {
      fields["MessageAttributes.entry.2.Name"] = "AWS.SNS.SMS.SenderID";
      fields["MessageAttributes.entry.2.Value.DataType"] = "String";
      fields["MessageAttributes.entry.2.Value.StringValue"] = o.senderId;
    }
    const body = form(fields);
    const headers = await signAws(o, "sns", url, body, "application/x-www-form-urlencoded");
    return post(url, { headers, body }, o, "sns");
  };
}

/**
 * An Android phone as the gateway, with SMS Gateway for Android: `url` is the phone's local address
 * (`http://192.168.1.20:8080`) or the app's cloud relay (`https://api.sms-gate.app/3rdparty/v1`), and the user and
 * password the app shows. The phone's own plan pays for the messages.
 */
export function smsGateway(o: HttpOptions & { url: string; username: string; password: string }): Sender {
  // The phone serves `/message`; the cloud relay, under `/3rdparty/v1`, takes `/messages`.
  const base = o.url.replace(/\/+$/, "");
  const url = /\/3rdparty\/v1$/.test(base) ? `${base}/messages` : `${base}/message`;
  return (m) =>
    post(
      url,
      {
        headers: { authorization: basic(o.username, o.password), "content-type": "application/json" },
        body: JSON.stringify({ textMessage: { text: m.text }, phoneNumbers: [m.to] }),
      },
      o,
      "sms-gateway",
    );
}
