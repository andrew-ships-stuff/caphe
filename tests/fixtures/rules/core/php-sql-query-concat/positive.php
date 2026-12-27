<?php
function find($pdo, $id) {
    return $pdo->query("SELECT * FROM people WHERE id = " . $id);
}