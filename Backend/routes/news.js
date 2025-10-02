import express from 'express';
import { body, validationResult } from 'express-validator';
import News from '../models/News.js';
import { protect, authorize } from '../middleware/auth.js';

const router = express.Router();

// Получение всех новостей
router.get('/', async (req, res) => {
  try {
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 10;
    const skip = (page - 1) * limit;

    const news = await News.find({ published: true })
      .populate('author', 'firstName lastName')
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit);

    const total = await News.countDocuments({ published: true });

    res.json({
      success: true,
      data: news,
      pagination: {
        page,
        pages: Math.ceil(total / limit),
        total
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Ошибка при получении новостей',
      error: error.message
    });
  }
});

// Создание новости (только админы)
router.post('/', [
  protect,
  authorize('admin', 'support'),
  body('title').notEmpty().withMessage('Заголовок обязателен'),
  body('content').notEmpty().withMessage('Содержание обязательно')
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({
        success: false,
        message: 'Ошибки валидации',
        errors: errors.array()
      });
    }

    const news = await News.create({
      ...req.body,
      author: req.user._id
    });

    await news.populate('author', 'firstName lastName');

    res.status(201).json({
      success: true,
      data: news
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Ошибка при создании новости',
      error: error.message
    });
  }
});

export default router;