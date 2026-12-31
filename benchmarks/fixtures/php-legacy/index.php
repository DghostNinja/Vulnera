<?php
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
echo $_GET['name'];
$cmd = $_GET['cmd'];
system($cmd);
$page = $_GET['page'];
include $page;
$target = $_GET['url'];
$ch = curl_init($target);
