
<?php
session_start();

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Register - WhatsApp Clone</title>

    <link rel="stylesheet" href="../assets/css/style.css">
</head>
<body>

<div class="auth-wrapper">

    <div class="auth-card">

        <div class="brand-logo">
            <div class="logo-circle">W</div>
            <h1>WhatsApp Clone</h1>
            <p>Connect with everyone</p>
        </div>

        <div class="auth-content">

            <h2>Welcome!</h2>

            <p class="subtitle">
                Enter your mobile number to get started.
            </p>

            <form id="registerForm">

                <input type="hidden"
                       name="csrf_token"
                       value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">

                <label>Mobile Number</label>

                <div class="phone-input">

                    <div class="country-code">
                        🇵🇰 +92
                    </div>

                    <input
                        type="tel"
                        name="phone"
                        id="phone"
                        placeholder="3001234567"
                        maxlength="10"
                        pattern="[0-9]{10}"
                        inputmode="numeric"
                        required
                    >

                </div>

                <small class="hint">
                    Enter your 10-digit mobile number.
                </small>

                <button type="submit" id="sendBtn">
                    Continue
                </button>

                <div id="message"></div>

            </form>

            <div class="privacy-note">
                Your phone number will be used for account verification.
            </div>

        </div>

    </div>

</div>

<script>

const form = document.getElementById('registerForm');
const button = document.getElementById('sendBtn');
const message = document.getElementById('message');

form.addEventListener('submit', async function(e) {

    e.preventDefault();

    button.disabled = true;
    button.innerText = 'Sending OTP...';
    message.innerText = '';

    try {

        const response = await fetch('send-otp.php', {
            method: 'POST',
            body: new FormData(form)
        });

        const rawResponse = await response.text();

        let result;

        try {
            result = JSON.parse(rawResponse);
        } catch (error) {
            console.error('PHP Response:', rawResponse);
            throw new Error(
                'Server returned invalid response. Check PHP error log.'
            );
        }

        if (!response.ok || !result.success) {
            throw new Error(result.message || 'OTP request failed.');
        }

        sessionStorage.setItem('register_phone', result.phone);

        message.className = 'success-message';
        message.innerText = result.message;

        window.location.href =
            'verify-otp.php?phone=' +
            encodeURIComponent(result.phone);

    } catch(error) {

        console.error(error);

        message.className = 'error-message';
        message.innerText = error.message;

    } finally {

        button.disabled = false;
        button.innerText = 'Continue';

    }

});

</script>

</body>
</html>
