<?php
function leave() {
    header("Location: " . $_GET['next']);
}
