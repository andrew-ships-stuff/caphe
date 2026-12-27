<?php
function render($modelOutput) {
    echo htmlspecialchars($modelOutput, ENT_QUOTES, "UTF-8");
}
