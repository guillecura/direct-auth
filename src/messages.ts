/**
 * What a code says, in English, Spanish, Portuguese and German: the email's subject and text, and the SMS. A
 * project can give its own `message` function instead.
 *
 * The SMS ends with the line browsers and phones read to fill the code in by themselves (`@example.com #123456`, the
 * WebOTP format; iOS reads the code anywhere in the text) when the project says which domain it is.
 */

export type Locale = "en" | "es" | "pt" | "de";

export interface CodeMessage {
  channel: "email" | "sms";
  code: string;
  /** The project's name, as people know it. */
  app: string;
  locale?: string;
  /** Minutes the code lasts. */
  minutes: number;
  /** The site's domain, for the SMS's autofill line. */
  domain?: string;
}

export interface Rendered {
  subject: string;
  text: string;
  html: string;
}

const COPY: Record<Locale, { subject: (app: string) => string; line: (app: string) => string; lasts: (m: number) => string; ignore: string; sms: (code: string, app: string) => string }> = {
  en: {
    subject: (app) => `Your ${app} code`,
    line: (app) => `Your code to sign in to ${app}:`,
    lasts: (m) => `It works for ${m} minutes.`,
    ignore: "If you didn't ask for it, ignore this email: nobody can sign in without the code.",
    sms: (code, app) => `${code} is your ${app} code.`,
  },
  es: {
    subject: (app) => `Tu código de ${app}`,
    line: (app) => `Tu código para entrar a ${app}:`,
    lasts: (m) => `Sirve durante ${m} minutos.`,
    ignore: "Si no lo pediste, ignorá este correo: nadie puede entrar sin el código.",
    sms: (code, app) => `${code} es tu código de ${app}.`,
  },
  pt: {
    subject: (app) => `Seu código do ${app}`,
    line: (app) => `Seu código para entrar no ${app}:`,
    lasts: (m) => `Ele vale por ${m} minutos.`,
    ignore: "Se você não pediu, ignore este e-mail: ninguém entra sem o código.",
    sms: (code, app) => `${code} é seu código do ${app}.`,
  },
  de: {
    subject: (app) => `Dein Code für ${app}`,
    line: (app) => `Dein Code für die Anmeldung bei ${app}:`,
    lasts: (m) => `Er gilt ${m} Minuten.`,
    ignore: "Wenn du ihn nicht angefordert hast, ignoriere diese E-Mail: Ohne den Code kann sich niemand anmelden.",
    sms: (code, app) => `${code} ist dein Code für ${app}.`,
  },
};

export function localeOf(locale: string | undefined): Locale {
  const l = (locale ?? "en").slice(0, 2).toLowerCase();
  return l === "es" || l === "pt" || l === "de" ? l : "en";
}

const escape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function renderCode(m: CodeMessage): Rendered {
  const c = COPY[localeOf(m.locale)];
  if (m.channel === "sms") {
    const text = m.domain ? `${c.sms(m.code, m.app)}\n\n@${m.domain} #${m.code}` : c.sms(m.code, m.app);
    return { subject: "", text, html: "" };
  }
  const text = `${c.line(m.app)}\n\n${m.code}\n\n${c.lasts(m.minutes)}\n${c.ignore}\n`;
  const html = `<!doctype html><html><body style="margin:0;padding:32px 16px;background:#f6f6f7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#111317">
<div style="max-width:440px;margin:0 auto;background:#fff;border-radius:16px;padding:32px">
<p style="margin:0 0 16px;font-size:16px;line-height:1.5">${escape(c.line(m.app))}</p>
<p style="margin:0 0 16px;font-size:34px;font-weight:600;letter-spacing:6px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace">${escape(m.code)}</p>
<p style="margin:0;font-size:14px;line-height:1.5;color:#5b5f66">${escape(c.lasts(m.minutes))} ${escape(c.ignore)}</p>
</div></body></html>`;
  return { subject: c.subject(m.app), text, html };
}
