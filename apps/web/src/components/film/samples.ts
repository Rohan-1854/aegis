/** Built-in, made-up messages. These are the only texts the 3D film is ever allowed to draw. */
export const SAMPLES = [
  { label: "Bank KYC text", says: "It says your account will be blocked today.", text: "Dear Customer, your bank account will be blocked today. Update KYC now: http://bank-kyc-update.top/login and share the OTP with our executive." },
  { label: "Parcel fee", says: "It wants a small fee for a parcel.", text: "Your package is on hold. Pay the customs fee of Rs 25 to redeliver: https://parcel-redelivery.top/pay" },
  { label: "Refund QR", says: "It promises you money back.", text: "upi://pay?pa=refund.helpdesk@bank&am=4999 scan to receive payment for your item" },
  { label: "Dinner plan", says: "", text: "Hey! Are we still on for dinner tomorrow at 8? I booked a table at the usual place." },
];

/** The first three are scams with a film; the last is an ordinary message. */
export const FILM_COUNT = 3;
