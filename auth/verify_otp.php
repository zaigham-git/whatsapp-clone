
<?php

ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

ob_start();

session_start();

require_once __DIR__ . '/../config/database.php';

function cleanOutput()
{
    if (ob_get_length()) {
        ob_clean();
    }
}

$phone = preg_replace(
    '/[^0-9+]/',
    '',
    $_GET['phone'] ?? $_POST['phone'] ?? ''
);

if (!preg_match('/^\+923[0-9]{9}$/', $phone)) {
    http_response_code(400);
    die('Invalid phone number.');
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';
    $otp = trim($_POST['otp'] ?? '');

    if (
        !hash_equals($_SESSION['csrf_token'], $token)
    ) {

        $error = 'Invalid security token. Refresh the page.';

    } elseif (!preg_match('/^[0-9]{6}$/', $otp)) {

        $error = 'Please enter a valid 6-digit OTP.';

    } else {

        try {

            $pdo->beginTransaction();

            // Get latest unused OTP
            $stmt = $pdo->prepare("
                SELECT *
                FROM otp_verifications
                WHERE phone = ?
                AND verified_at IS NULL
                ORDER BY id DESC
                LIMIT 1
                FOR UPDATE
            ");

            $stmt->execute([$phone]);

            $record = $stmt->fetch();

            if (!$record) {

                $error = 'OTP not found. Please request a new OTP.';

            } elseif (strtotime($record['expires_at']) < time()) {

                $error = 'OTP expired. Please request a new OTP.';

            } elseif ((int)$record['attempts'] >= 5) {

                $error = 'Maximum attempts reached. Request a new OTP.';

            } else {

                // Increment attempts
                $stmt = $pdo->prepare("
                    UPDATE otp_verifications
                    SET attempts = attempts + 1
                    WHERE id = ?
                ");

                $stmt->execute([$record['id']]);

                // Verify OTP hash
                if (password_verify($otp, $record['otp_hash'])) {

                    // Mark OTP as verified
                    $stmt = $pdo->prepare("
                        UPDATE otp_verifications
                        SET verified_at = NOW()
                        WHERE id = ?
                    ");

                    $stmt->execute([$record['id']]);

                    // Create or update user
                    $stmt = $pdo->prepare("
                        INSERT INTO users
                        (phone, is_verified)
                        VALUES (?, 1)
                        ON DUPLICATE KEY UPDATE
                        is_verified = 1
                    ");

                    $stmt->execute([$phone]);

                    // Get user ID
                    $stmt = $pdo->prepare("
                        SELECT id, username
                        FROM users
                        WHERE phone = ?
                        LIMIT 1
                    ");

                    $stmt->execute([$phone]);

                    $user = $stmt->fetch();

                    $pdo->commit();

                    // Secure login session
                    session_regenerate_id(true);

                    $_SESSION['user_id'] = $user['id'];
                    $_SESSION['user_phone'] = $phone;

                    unset($_SESSION['demo_otp']);

                    // Redirect according to profile
                    if (empty($user['username'])) {

                        header(
                            'Location: ../profile/edit-profile.php'
                        );

                    } else {

                        header(
                            'Location: ../chat/index.php'
                        );

                    }

                    cleanOutput();
                    exit;

                } else {

                    $error = 'Incorrect OTP. Please try again.';

                }

            }

            $pdo->commit();

        } catch (Throwable $e) {

            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }

            error_log(
                'VERIFY OTP ERROR: ' . $e->getMessage()
            );

            $error = 'Server error. Please try again later.';

        }

    }

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>Verify OTP - WhatsApp Clone</title>

    <link rel="stylesheet"
          href="../assets/css/style.css">

</head>

<body>

<div class="auth-wrapper">

    <div class="auth-card">

        <div class="brand-logo">

            <div class="logo-circle">W</div>

            <h1>WhatsApp Clone</h1>

            <p>Phone verification</p>

        </div>

        <div class="auth-content">

            <h2>Verify your number</h2>

            <p class="subtitle">

                Enter the 6-digit verification code sent to

                <?= htmlspecialchars($phone, ENT_QUOTES, 'UTF-8') ?>

            </p>

            <?php

            // Show OTP only in local development
            if (
                ($_ENV['APP_ENV'] ?? 'local') === 'local' &&
                isset($_SESSION['demo_otp']) &&
                $_SESSION['demo_otp']['phone'] === $phone
            ):

            ?>

                <div class="demo-code">

                    Localhost Testing OTP

                    <strong>
                        <?= htmlspecialchars(
                            $_SESSION['demo_otp']['code'],
                            ENT_QUOTES,
                            'UTF-8'
                        ) ?>
                    </strong>

                </div>

            <?php endif; ?>

            <?php if ($error): ?>

                <div class="error-message">

                    <?= htmlspecialchars(
                        $error,
                        ENT_QUOTES,
                        'UTF-8'
                    ) ?>

                </div>

            <?php endif; ?>

            <form method="POST">

                <input type="hidden"
                       name="csrf_token"
                       value="<?= htmlspecialchars(
                           $_SESSION['csrf_token'],
                           ENT_QUOTES,
                           'UTF-8'
                       ) ?>">

                <input type="hidden"
                       name="phone"
                       value="<?= htmlspecialchars(
                           $phone,
                           ENT_QUOTES,
                           'UTF-8'
                       ) ?>">

                <label>Verification Code</label>

                <input
                    type="text"
                    name="otp"
                    placeholder="Enter 6-digit OTP"
                    maxlength="6"
                    pattern="[0-9]{6}"
                    inputmode="numeric"
                    autocomplete="one-time-code"
                    required
                    style="width:100%;height:52px;padding:12px;border:1px solid #ddd;border-radius:9px;font-size:20px;letter-spacing:7px;"
                >

                <button type="submit">
                    Verify OTP
                </button>

            </form>

            <div class="privacy-note">

                Your account is protected with phone verification.

            </div>

        </div>

    </div>

</div>

</body>
</html>
