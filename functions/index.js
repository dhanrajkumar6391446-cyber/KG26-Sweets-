JavaScript

const { onDocumentCreated } = require('firebase-functions/v2/firestore');
const { onCall, HttpsError } = require('firebase-functions/v2/https');
const { initializeApp } = require('firebase-admin/app');
const { getFirestore, FieldValue } = require('firebase-admin/firestore');
const crypto = require('crypto');

initializeApp();

const db = getFirestore();
const OWNER_UID = 'kOJvCCuvuGd0plfIN47HxsrFRI43';

const hashOtp = (orderId, otp) =>
  crypto.createHash('sha256')
    .update(`${orderId}:${otp}`)
    .digest('hex');

const safeEqual = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

async function roleOf(uid) {
  if (uid === OWNER_UID) return 'owner';

  const snap = await db.collection('users').doc(uid).get();
  return snap.exists ? snap.data().role : 'customer';
}

// Create a private OTP record once for every new order.
exports.createDeliveryOtp = onDocumentCreated(
  {
    document: 'orders/{orderId}',
    region: 'asia-south1'
  },
  async event => {
    const orderId = event.params.orderId;
    const order = event.data?.data();

    if (!order || !order.userId) return;

    const secretRef = db.collection('deliveryOtpSecrets').doc(orderId);
    const otp = String(crypto.randomInt(0, 1000000)).padStart(6, '0');

    await db.runTransaction(async tx => {
      const existing = await tx.get(secretRef);

      // Prevent duplicate trigger executions from replacing an OTP.
      if (existing.exists) return;

      tx.create(secretRef, {
        userId: order.userId,
        otp,
        otpHash: hashOtp(orderId, otp),
        attempts: 0,
        createdAt: FieldValue.serverTimestamp(),
        expiresAt: Date.now() + 24 * 60 * 60 * 1000,
        verifiedAt: null
      });
    });
  }
);

// Customer can retrieve their OTP only when the order is ready.
exports.getDeliveryOtp = onCall(
  { region: 'asia-south1' },
  async request => {
    if (!request.auth) {
      throw new HttpsError('unauthenticated', 'Please sign in.');
    }

    const orderId = String(request.data?.orderId || '');

    if (!/^[A-Za-z0-9_-]{10,100}$/.test(orderId)) {
      throw new HttpsError('invalid-argument', 'Invalid order.');
    }

    const [orderSnap, secretSnap] = await Promise.all([
      db.collection('orders').doc(orderId).get(),
      db.collection('deliveryOtpSecrets').doc(orderId).get()
    ]);

    if (!orderSnap.exists ||
        orderSnap.data().userId !== request.auth.uid) {
      throw new HttpsError('permission-denied', 'Not your order.');
    }

    if (orderSnap.data().status !== 'ready') {
      throw new HttpsError(
        'failed-precondition',
        'OTP is available when the order is ready.'
      );
    }

    if (!secretSnap.exists) {
      throw new HttpsError(
        'unavailable',
        'OTP is being prepared. Try again shortly.'
      );
    }

    const secret = secretSnap.data();

    if (secret.verifiedAt || secret.expiresAt < Date.now()) {
      throw new HttpsError(
        'failed-precondition',
        'OTP expired or already used.'
      );
    }

    return { otp: secret.otp };
  }
);

// Staff or owner verifies OTP and marks order delivered.
exports.verifyDeliveryOtp = onCall(
  { region: 'asia-south1' },
  async request => {
    if (!request.auth) {
      throw new HttpsError('unauthenticated', 'Please sign in.');
    }

    const role = await roleOf(request.auth.uid);

    if (role !== 'staff' && role !== 'owner') {
      throw new HttpsError(
        'permission-denied',
        'Staff or owner access required.'
      );
    }

    const orderId = String(request.data?.orderId || '');
    const otp = String(request.data?.otp || '');

    if (!/^[A-Za-z0-9_-]{10,100}$/.test(orderId) ||
        !/^\d{6}$/.test(otp)) {
      throw new HttpsError(
        'invalid-argument',
        'Invalid order or OTP.'
      );
    }

    const orderRef = db.collection('orders').doc(orderId);
    const secretRef = db.collection('deliveryOtpSecrets').doc(orderId);

    const result = await db.runTransaction(async tx => {
      const [orderSnap, secretSnap] = await Promise.all([
        tx.get(orderRef),
        tx.get(secretRef)
      ]);

      if (!orderSnap.exists || !secretSnap.exists) {
        throw new HttpsError('not-found', 'Order or OTP not found.');
      }

      const order = orderSnap.data();
      const secret = secretSnap.data();

      if (order.status !== 'ready') {
        throw new HttpsError(
          'failed-precondition',
          'Order is not ready for delivery.'
        );
      }

      if (secret.verifiedAt || secret.expiresAt < Date.now()) {
        throw new HttpsError(
          'failed-precondition',
          'OTP expired or already used.'
        );
      }

      if (secret.attempts >= 5) {
        throw new HttpsError(
          'resource-exhausted',
          'Too many wrong attempts. Contact owner.'
        );
      }

      if (!safeEqual(secret.otpHash, hashOtp(orderId, otp))) {
        tx.update(secretRef, {
          attempts: FieldValue.increment(1)
        });
        return false;
      }

      tx.update(secretRef, {
        verifiedAt: FieldValue.serverTimestamp(),
        otp: FieldValue.delete()
      });

      tx.update(orderRef, {
        status: 'delivered',
        statusUpdatedAt: FieldValue.serverTimestamp(),
        deliveredAt: FieldValue.serverTimestamp(),
        deliveredBy: request.auth.uid
      });

      for (const line of (order.lines || [])) {
        if (line.productId) {
          tx.set(
            db.collection('products').doc(line.productId),
            {
              salesCount: FieldValue.increment(
                Number(line.count || 1)
              )
            },
            { merge: true }
          );
        }
      }

      return true;
    });

    if (result === false) {
      throw new HttpsError('permission-denied', 'Incorrect OTP.');
    }

    return { success: true };
  }
);
