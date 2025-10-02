import express from 'express';
import cors from 'cors';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

// Подключение к MongoDB
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/student_support';
mongoose.connect(MONGODB_URI)
  .then(() => console.log('✅ MongoDB connected successfully'))
  .catch(err => {
    console.log('❌ MongoDB connection error:', err.message);
    process.exit(1);
  });

// Модели
const UserSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, default: 'student' },
  studentInfo: {
    university: String,
    faculty: String,
    course: Number,
    phone: String,
    isOrphan: { type: Boolean, default: false },
    isLowIncome: { type: Boolean, default: false }
  },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', UserSchema);

const SessionSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  token: { type: String, required: true },
  deviceInfo: String,
  lastActivity: { type: Date, default: Date.now },
  expiresAt: { type: Date, required: true }
});

const Session = mongoose.model('Session', SessionSchema);

// Middleware для проверки токена
const auth = async (req, res, next) => {
  try {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    
    if (!token) {
      return res.status(401).json({ success: false, message: 'No token provided' });
    }

    const session = await Session.findOne({ token }).populate('userId');
    if (!session || session.expiresAt < new Date()) {
      await Session.deleteOne({ token });
      return res.status(401).json({ success: false, message: 'Invalid or expired token' });
    }

    // Обновляем время последней активности
    session.lastActivity = new Date();
    await session.save();

    req.user = session.userId;
    next();
  } catch (error) {
    res.status(401).json({ success: false, message: 'Invalid token' });
  }
};

// Регистрация
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password, studentInfo } = req.body;
    
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ 
        success: false, 
        message: 'Пользователь с таким email уже существует' 
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    
    const user = new User({ 
      name, 
      email, 
      password: hashedPassword,
      studentInfo: studentInfo || {}
    });
    
    await user.save();

    // Создаем сессию
    const token = jwt.sign(
      { userId: user._id },
      process.env.JWT_SECRET || 'fallback_secret',
      { expiresIn: '30d' }
    );

    const session = new Session({
      userId: user._id,
      token,
      deviceInfo: req.headers['user-agent'],
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000) // 30 дней
    });
    await session.save();

    res.status(201).json({ 
      success: true, 
      message: 'Пользователь успешно зарегистрирован',
      token,
      user: { 
        id: user._id, 
        name: user.name, 
        email: user.email,
        role: user.role,
        studentInfo: user.studentInfo
      }
    });
    
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Ошибка сервера при регистрации' 
    });
  }
});

// Авторизация
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ 
        success: false, 
        message: 'Неверный email или пароль' 
      });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ 
        success: false, 
        message: 'Неверный email или пароль' 
      });
    }

    // Создаем новую сессию
    const token = jwt.sign(
      { userId: user._id },
      process.env.JWT_SECRET || 'fallback_secret',
      { expiresIn: '30d' }
    );

    const session = new Session({
      userId: user._id,
      token,
      deviceInfo: req.headers['user-agent'],
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
    });
    await session.save();

    res.json({ 
      success: true, 
      message: 'Вход выполнен успешно',
      token,
      user: { 
        id: user._id, 
        name: user.name, 
        email: user.email,
        role: user.role,
        studentInfo: user.studentInfo
      }
    });
    
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Ошибка сервера при авторизации' 
    });
  }
});

// Выход
app.post('/api/logout', auth, async (req, res) => {
  try {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    await Session.deleteOne({ token });
    res.json({ success: true, message: 'Выход выполнен успешно' });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Ошибка при выходе' });
  }
});

// Получение профиля
app.get('/api/profile', auth, async (req, res) => {
  res.json({
    success: true,
    user: req.user
  });
});

// Обновление профиля
app.put('/api/profile', auth, async (req, res) => {
  try {
    const { name, studentInfo } = req.body;
    
    const user = await User.findByIdAndUpdate(
      req.user._id,
      { 
        name,
        studentInfo: { ...req.user.studentInfo, ...studentInfo }
      },
      { new: true }
    );

    res.json({
      success: true,
      message: 'Профиль обновлен',
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        studentInfo: user.studentInfo
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Ошибка при обновлении профиля' });
  }
});

// Новости
app.get('/api/news', async (req, res) => {
  const news = [
    { 
      id: 1, 
      title: 'Новые льготы для студентов-сирот', 
      date: '2024-01-15',
      content: 'С 1 февраля вступают в силу новые правила оформления социальной стипендии для студентов-сирот. Теперь процесс стал проще и быстрее.',
      category: 'benefits'
    },
    { 
      id: 2, 
      title: 'Образовательные гранты от фонда "Будущее"', 
      date: '2024-01-10',
      content: 'Фонд "Будущее" объявил о старте программы дополнительных грантов для студентов-сирот. Подача заявок до 1 марта.',
      category: 'grants'
    }
  ];
  
  res.json({ success: true, news });
});

// Льготы
app.get('/api/benefits', async (req, res) => {
  const benefits = [
    {
      id: 1,
      title: 'Социальная стипендия',
      description: 'Ежемесячная выплата для студентов из социально незащищенных семей',
      amount: '4500 руб./мес',
      requirements: ['Документ подтверждающий статус', 'Справка о доходах семьи'],
      contacts: 'Отдел социальной поддержки: social@university.ru'
    }
  ];
  res.json({ success: true, benefits });
});

// Гранты
app.get('/api/grants', async (req, res) => {
  const grants = [
    {
      id: 1,
      title: 'Грант на обучение',
      provider: 'Фонд "Образование для всех"',
      amount: 'до 100000 руб.',
      deadline: '2024-03-01',
      requirements: ['Академическая успеваемость', 'Социальный статус']
    }
  ];
  res.json({ success: true, grants });
});

// Проверка здоровья
app.get('/api/health', (req, res) => {
  res.json({ 
    success: true, 
    message: 'Server is running', 
    timestamp: new Date().toISOString() 
  });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log('🚀 Server running on http://localhost:' + PORT);
});