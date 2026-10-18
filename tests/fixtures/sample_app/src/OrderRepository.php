<?php
namespace App\Repository;

class OrderRepository
{
    public function findByCustomer($conn, $id)
    {
        // vulnerable: string concatenation in SQL
        return $conn->executeQuery("SELECT * FROM orders WHERE customer = " . $_GET['id'])->fetchAllAssociative();
    }

    public function safe($conn, $id)
    {
        return $conn->executeQuery("SELECT * FROM orders WHERE customer = ?", [$id]);
    }

    public function run($input)
    {
        return shell_exec("ls " . $input);
    }
}
