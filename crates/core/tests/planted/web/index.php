<?php
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = '$id'");

$stmt = $conn->prepare('SELECT * FROM users WHERE id = ?');
$stmt->bind_param('i', $id);

include($_GET['page'] . '.php');

echo "Hello " . $_GET['name'];
echo "Hello " . htmlspecialchars($_GET['name']);

$body = file_get_contents('php://input');
