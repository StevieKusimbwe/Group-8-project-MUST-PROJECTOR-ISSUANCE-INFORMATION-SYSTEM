<?php
session_start();
require_once 'db.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email    = trim($_POST['email']    ?? '');
    $password =      $_POST['password'] ?? '';

    if (empty($email) || empty($password)) {
        echo "<script>alert('Please fill in all fields.'); window.history.back();</script>";
        exit();
    }

    $stmt = mysqli_prepare($conn, "SELECT id, username, password, role FROM tbl_users WHERE email = ?");
    mysqli_stmt_bind_param($stmt, 's', $email);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    $user   = mysqli_fetch_assoc($result);
    mysqli_stmt_close($stmt);

    if ($user && password_verify($password, $user['password'])) {
        $_SESSION['user_id']  = $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['role']     = $user['role'];
        mysqli_close($conn);

       //Redirection based on role : either as an admin or teller
        if ($user['role'] === 'admin') {
            header("Location: admin_dashboard.html");
        } else {
            header("Location: dashboard.php");
        }
        exit();
        
    } else {
        mysqli_close($conn);
        echo "<script>alert('Invalid email or password.'); window.history.back();</script>";
        exit();
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login</title>
    <link rel="stylesheet" href="style.css">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
</head>
<body>
    <div class="container">
        <div class="form-container">
            <h3>Login</h3>
            <form action="" method="POST">
            <div class="input-group">
                
                <label for="email">Email</label>
                <input type="email" id="email" name="email" placeholder="Enter email" required><br><br>
                

                <label for="password">Password</label>

                <div class="password-box">
                <input type="password" id="password" name="password" placeholder="Enter password" required>
                <i class="fa-solid fa-eye" id="togglePassword"></i>
                </div>

                <br>

                <p class="link">Do not have an account?  <a href="register.php">Register</a></p>

                <button type="submit">Login</button>
            </div>
        </form>
        </div>
    </div>

    <script>
        const passwordInput = document.getElementById("password");
        const toggleIcon    = document.getElementById("togglePassword");

        toggleIcon.addEventListener("click", function () {
            const isHidden = passwordInput.getAttribute("type") === "password";
            passwordInput.setAttribute("type", isHidden ? "text" : "password");
            this.classList.toggle("fa-eye");
            this.classList.toggle("fa-eye-slash");
        });
    </script>
</body>
</html>
