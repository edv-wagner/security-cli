<?php
// ruleid: secaudit.doctrine.raw-sql-concat
$conn->executeQuery("SELECT * FROM o WHERE c = " . $id);
// ruleid: secaudit.doctrine.raw-sql-concat
$em->createQuery("SELECT o FROM Order o WHERE o.c = " . $request->get('c'));
// ok: secaudit.doctrine.raw-sql-concat
$conn->executeQuery("SELECT * FROM o WHERE c = ?", [$id]);
// ok: secaudit.doctrine.raw-sql-concat
$qb->where('o.c = :c')->setParameter('c', $id);

// ruleid: secaudit.symfony.csrf-disabled
$resolver->setDefaults(['csrf_protection' => false, 'data_class' => X::class]);
// ok: secaudit.symfony.csrf-disabled
$resolver->setDefaults(['csrf_protection' => true]);
