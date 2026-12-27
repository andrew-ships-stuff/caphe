<?php
function find($pdo, $id) {
    $stmt = $pdo->prepare("SELECT * FROM people WHERE id = ?");
    return $stmt;
}