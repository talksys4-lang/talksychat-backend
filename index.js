
const express = require("express");
const axios = require("axios");
const bcrypt = require("bcryptjs");
const admin = require("firebase-admin");
const cors = require("cors");

const app = express();
app.use(cors());
app.use(express.json());
app.get("/", (req, res) => {
  res.send("Backend Connected Successfully 🚀");
});
// 🔥 Load Firebase Admin Key
const serviceAccount = require("./serviceAccountKey.json");

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

const db = admin.firestore();

const OTP_EXPIRY_MINUTES = 5;
const MAX_ATTEMPTS = 3;

// Generate 6 digit OTP
function generateOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

// ================= SEND OTP =================
app.post("/send-otp", async (req, res) => {
  try {
    const { phone } = req.body;

    if (!phone) {
      return res.status(400).json({ error: "Phone number required" });
    }

    const formattedPhone = phone.startsWith("234")
      ? phone
      : "234" + phone.replace(/^0/, "");

    const otp = generateOTP();
    const hashedOtp = await bcrypt.hash(otp, 10);

    const userRef = db.collection("users").doc(formattedPhone);

    await userRef.set({
      phone: formattedPhone,
      otp: hashedOtp,
      otpCreatedAt: admin.firestore.FieldValue.serverTimestamp(),
      attempts: 0,
    }, { merge: true });

    // 🔥 SEND SMS USING TERMII
    await axios.post(
      "https://api.ng.termii.com/api/sms/send",
      {
        to: formattedPhone,
        from: "N-Alert",
        sms: `Your OTP code is ${otp}`,
        type: "plain",
        channel: "generic",
        api_key: process.env.TERMII_API_KEY,
      }
    );

    res.json({ message: "OTP sent successfully" });

  } catch (error) {
    console.error("SEND OTP ERROR:", error.response?.data || error.message);
    res.status(500).json({ error: "Failed to send OTP" });
  }
});

// ================= VERIFY OTP =================
app.post("/verify-otp", async (req, res) => {
  try {
    const { phone, otp } = req.body;

    if (!phone || !otp) {
      return res.status(400).json({ error: "Phone and OTP required" });
    }

    const formattedPhone = phone.startsWith("234")
      ? phone
      : "234" + phone.replace(/^0/, "");

    const userRef = db.collection("users").doc(formattedPhone);
    const userDoc = await userRef.get();

    if (!userDoc.exists) {
      return res.status(400).json({ error: "User not found" });
    }

    const userData = userDoc.data();

    if (userData.attempts >= MAX_ATTEMPTS) {
      return res.status(403).json({ error: "Too many attempts" });
    }

    const isMatch = await bcrypt.compare(otp, userData.otp);

    if (!isMatch) {
      await userRef.update({
        attempts: admin.firestore.FieldValue.increment(1),
      });

      return res.status(400).json({ error: "Invalid OTP" });
    }

    await userRef.update({
      verified: true,
      otp: null,
      attempts: 0,
    });

    res.json({ message: "Phone verified successfully" });

  } catch (error) {
    console.error("VERIFY OTP ERROR:", error.message);
    res.status(500).json({ error: "Verification failed" });
  }
});

app.listen(5000, "0.0.0.0", () => {
  console.log("Server running on port 5000");
});
