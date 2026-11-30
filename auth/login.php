
<?php

// Prevent PHP warnings from corrupting JSON response
ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

ob_start();

session_start();

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../config/database.php';

// JSON response helper
function sendResponse($success, $message, $extra = [], $status = 200)
{
    http_response_code($status);

    if (ob_get_length()) {
        ob_clean();
    }

    echo json_encode(array_merge([
        'success' => $success,
        'message' => $message
    ], $extra));

    exit;
}

// Only POST requests allowed
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    sendResponse(false, 'Invalid request method.', [], 405);
}

// CSRF verification
$token = $_POST['csrf_token'] ?? '';

if (
    empty($_SESSION['csrf_token']) ||
    !hash_equals($_SESSION['csrf_token'], $token)
) {
    sendResponse(false, 'Security token expired. Refresh the page.', [], 403);
}

// Validate phone
$phoneInput = preg_replace('/\D/', '', $_POST['phone'] ?? '');

if (!preg_match('/^3[0-9]{9}$/', $phoneInput)) {
    sendResponse(false, 'Please enter a valid Pakistani mobile number.');
}

$phone = '+92' . $phoneInput;

try {

    // Check latest OTP request
    $stmt = $pdo->prepare("
        SELECT created_at
        FROM otp_verifications
        WHERE phone = ?
        ORDER BY id DESC
        LIMIT 1
    ");

    $stmt->execute([$phone]);

    $lastRequest = $stmt->fetch();

    // 60 seconds cooldown
    if ($lastRequest) {

        $lastTime = strtotime($lastRequest['created_at']);

        $remaining = 60 - (time() - $lastTime);

        if ($remaining > 0) {
            sendResponse(
                false,
                "Please wait {$remaining} seconds before requesting another OTP."
            );
        }
    }

    // Generate 6 digit OTP
    $otp = (string) random_int(100000, 999999);

    // Hash OTP before storing
    $otpHash = password_hash($otp, PASSWORD_DEFAULT);

    // OTP expires after 5 minutes
    $expiry = date(
        'Y-m-d H:i:s',
        time() + 300
    );

    // Remove previous unused OTP requests
    $stmt = $pdo->prepare("
        DELETE FROM otp_verifications
        WHERE phone = ?
        AND verified_at IS NULL
    ");

    $stmt->execute([$phone]);

    // Save new OTP
    $stmt = $pdo->prepare("
        INSERT INTO otp_verifications
        (
            phone,
            otp_hash,
            expires_at,
            attempts
        )
        VALUES (?, ?, ?, 0)
    ");

    $stmt->execute([
        $phone,
        $otpHash,
        $expiry
    ]);

    // Localhost demo OTP
    // This is NOT for production.
    $_SESSION['demo_otp'] = [
        'phone' => $phone,
        'code' => $otp
    ];

    sendResponse(
        true,
        'OTP generated successfully.',
        [
            'phone' => $phone,
            'demo' => true
        ]
    );

} catch (Throwable $e) {

    error_log(
        'SEND OTP ERROR: ' . $e->getMessage()
    );

    sendResponse(
        false,
        'Server error. Please check PHP error log.',
        [],
        500
    );

}
