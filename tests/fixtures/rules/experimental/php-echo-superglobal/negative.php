<?php
function showName() {
    echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
}
